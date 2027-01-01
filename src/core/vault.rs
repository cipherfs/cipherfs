//! # Vault API
//!
//! Files have stable identities; a path is an attribute of each version.
//! Every mutation is one signed segment in this device's log (or one
//! multi-segment batch) and is applied through the same code path as a
//! segment received from another device.
//!
//! ```rust,no_run
//! use cipherfs::core::Vault;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let vault = Vault::create("./my-vault", "password123")?;
//! vault.write_file("hello.txt", b"Hello, World!")?;
//! let content = vault.read_file("hello.txt")?;
//! println!("{}", String::from_utf8_lossy(&content));
//! vault.close()?;
//! # Ok(())
//! # }
//! ```

use crate::core::attributes::{Attribute, ContentType};
use crate::core::storage::local_entries::{self, LocalEntry};
use crate::core::wire::WireValue;
use crate::core::{
    Error, ObjectName, Result,
    chunking::ChunkingStrategy,
    crypto::{
        Argon2Params, ContentCipher, DeviceKey, EncryptionAlgorithm, HashAlgorithm, KdfAlgorithm,
        KeyManager, RecoveryKey,
    },
    index::{
        BatchPart, ContentBody, ContentScheme, DeviceId, DirectoryBody, FileId, IndexRecord,
        KeyEpoch, MAX_UNIT_PLAINTEXT_BYTES, MemberRecord, MembershipView, Role, Segment, SubtreeId,
        UnitEncryption, UnitId, UnitRef, VaultId, VersionBody, VersionId, VersionRecord,
        apply::{self, TxCausal},
        segment,
    },
    storage::{
        ContentAddressedStorage, MetadataStore, VaultConfig,
        metadata_store::{FileState, Identity, StoredVersion, Table, TxRead, WriteTx},
    },
};
use argon2::password_hash::phc::SaltString;
use base64::Engine as _;
use local_only::Located;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

use segment::validate_original_contribution_sizes;

fn encode_local_segment(
    segment: &Segment,
    index_key: &[u8; 32],
    device: &DeviceKey,
) -> Result<Vec<u8>> {
    validate_original_contribution_sizes(segment, 0)?;
    let wire = segment::encode(segment, index_key, device)?;
    segment::validate_descriptor_contribution_size(segment, wire.len())?;
    Ok(wire)
}

mod attributes;
mod audit;
pub use audit::{AuditDenialObserver, AuditFrontendObserver};
mod audit_query;
mod audit_retention;
pub use audit_retention::{AUDIT_RETENTION_OBSERVATION_MAX_COUNT, AuditCleanupSession};
mod checkpoint;
mod checkpoint_jobs;
pub use checkpoint_jobs::{
    CheckpointCatalogueBatch, CheckpointCatalogueJobId, CheckpointCatalogueJobOptions,
};
mod checkpoint_publication;
#[cfg(feature = "sync")]
pub(crate) use crate::core::storage::anchor_archive::ArchivedChain;
#[cfg(feature = "sync")]
pub(crate) use checkpoint_publication::finality_plans::UpgradeGuardrailGap;
pub use checkpoint_publication::{
    CheckpointActivationPhase, CheckpointActivationProgress, CheckpointAttestationProgress,
    CheckpointCandidateOutcome, CheckpointCatalogueBuildProgress, CheckpointContributions,
    CheckpointDataPreparation, CheckpointDiscoveryOptions, CheckpointDiscoveryProgress,
    CheckpointDiscoveryRequest, CheckpointExportDelivery, CheckpointExportNext,
    CheckpointExportProgress, CheckpointImportInputPage, CheckpointImportOptions,
    CheckpointImportPhase, CheckpointImportProgress, CheckpointInputBuildOptions,
    CheckpointInputBuildProgress, CheckpointInputBuildSession, CheckpointInputPartition,
    CheckpointMaintenanceProgress, CheckpointPublicationReservation, CheckpointShadowAbort,
    CheckpointShadowOptions, CheckpointShadowPhase, CheckpointShadowProgress,
    CheckpointShardBuildProgress, CheckpointSource, CheckpointSourceCut,
    PreparedCheckpointManifest, SurvivorCheck, VerifiedCheckpointApproval,
};
mod conflicts;
pub use conflicts::{ConflictContinuation, ConflictInfo, ConflictKind, ConflictPage};
mod content_fetch;
pub use content_fetch::{ContentFetchOptions, ContentFetchReport};
mod content_activity;
pub use content_activity::ContentActivitySubscription;
mod content_sources;
pub use content_sources::{PackLocatorIndex, VolumeStoreConfigSource};
mod peer_content;
pub use peer_content::PeerContentAccess;
pub(in crate::core) mod directories;
pub use directories::{EntryContinuation, EntryInfo, EntryKind, EntryPage};
mod pages;
pub use pages::MAX_PAGE_ENTRIES;
mod export;
pub use export::{ExportOptions, ExportReport};
mod format_info;
pub use format_info::{
    AlgorithmsInUse, AllowedAlgorithms, ChunkingParameters, KdfParameters, VaultFormatInfo,
};
mod handles;
pub use handles::VaultFileHandle;
mod history;
pub use history::{
    HistoryContinuation, HistoryPage, PathVersionsPage, TrashContinuation, TrashEntry, TrashPage,
    TrashRestoreReport, VersionInfo,
};
mod local_only;
pub(in crate::core) mod local_only_matcher;
pub use local_only::Publish;
mod durability;
mod local_policy;
mod server_cache;
pub use durability::{DurabilityRequirement, VersionDurability};
pub use server_cache::ServerCachePolicy;
pub(super) mod cache_storage;
mod fsck;
mod full_storage;
pub(super) mod incoming_units;
mod log_archive;
mod maintenance;
#[cfg(test)]
mod missing_units_tests;
#[cfg(test)]
mod probe_cost_tests;

/// T5 load C: the unit keys of the measurement, built like `for_test`.
#[cfg(test)]
fn probe_cost_keys(
    vault: VaultId,
    master: &[u8; 32],
    local: &[u8; 32],
    epochs: &[[u8; 32]],
    subtree: SubtreeId,
) -> Result<UnitKeys> {
    UnitKeys::for_test(vault, master, local, epochs, subtree)
}

/// T5 load C: the reference and stored bytes of a sealed unit.
#[cfg(test)]
fn probe_cost_parts(sealed: (UnitRef, UnitEncryption, Vec<u8>)) -> (UnitRef, Vec<u8>) {
    (sealed.0, sealed.2)
}

/// T5 load C after compression: a copy sealed under scheme 2, listed
/// separately from the before/after ratio.
#[cfg(test)]
#[test]
#[ignore = "T5 measurement; run in release with --ignored --nocapture"]
fn probe_cost_undeclared_scheme_two_copy() -> Result<()> {
    probe_cost_tests::measure("scheme2_compressible", true)
}
mod pack_slots;
pub use pack_slots::{PackSlotReservation, PreparedPackSlot};
mod remote_packs;
mod volume_placement;
pub use remote_packs::{PreparedRemotePack, RemotePackOptions, RemotePackPlacement};
mod policy;
mod reclamation;
pub use reclamation::{
    AnchorPlan, CompletionRecord, PendingFence, PlanCompletion, PlanStatus, PlannedReclamation,
    ReclaimPhase, ReclaimProgress, ReclaimRound, ReclaimTask, ReclamationDraft, StoreReclaimer,
    StoreReclamationDraft, UnreadyPlan, UnreadyReason,
};
mod recovery_claims;
pub use fsck::FsckReport;
mod sealing;
mod unlock;
pub use maintenance::{
    Clock, MaintenanceReport, ReferenceRepairProgress, RetirementContinuation, RetirementInfo,
    RetirementPage, RetirementState, StoreGcObservation, StoreGcView, SystemClock,
};
pub use recovery_claims::{RecoveryClaimInfo, RecoveryDecision};
mod positions;
pub use positions::{DeviceInfo, Holder, OnlyLocalContinuation, OnlyLocalPage};
mod authority_keys;
pub(in crate::core) mod devices;
mod range;
mod recovery;
pub use devices::{
    EnrollmentArchive, EnrollmentArchiveCarrier, EnrollmentBundle, EnrollmentRequest, InitInfo,
    PendingDevice,
};
pub use recovery::RecoveryKeyStatus;
#[cfg(feature = "sync")]
pub(crate) use recovery::{RecoveryPath, VerifiedRecoveryArchive, VerifiedRecoveryLog};
mod pending;
mod publisher;
pub use pending::PublisherOptions;
mod staging_space;
#[cfg(feature = "sync")]
pub(crate) use staging_space::filesystem_space;
mod streaming;
mod write_reuse;
pub use streaming::{StagedWrite, WriteReceipt};
mod objects;
pub use objects::{MAX_OBJECT_BODY_BYTES, ObjectInfo};
#[cfg(all(test, feature = "sync"))]
mod cross_generation_tests;
#[cfg(all(test, feature = "sync"))]
mod future_fixture_tests;
#[cfg(test)]
mod original_input_tests;
mod sync;
pub use sync::{PAGE_RESEND_SCAN_SEGMENTS_COUNT, ResendScanProgress};

thread_local! {
    /// Set while due manifest pages are being sent, so that commit does not
    /// try to send them again first.
    static SENDING_DUE_PAGES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Where an injected failure stops a manifest page re-send.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::core) enum ResendFault {
    /// Before the pages are queued.
    BeforeSend,
    /// After the pages are queued, before the due mark is cleared.
    AfterSend,
}

#[cfg(test)]
thread_local! {
    pub(in crate::core) static RESEND_FAULT: std::cell::Cell<Option<ResendFault>> =
        const { std::cell::Cell::new(None) };
}
mod unit_cache;
pub use unit_cache::{DEFAULT_PLAINTEXT_UNIT_CACHE_MAX_BYTES, PlaintextUnitCacheStats};
pub(in crate::core) mod write_options;
pub use write_options::{StoragePolicy, VaultWriteOptions};

/// Safety cardinality derived from the minimum encoded operation identity.
const MAX_RECORDS_PER_SEGMENT: usize = crate::core::storage::unpublished::SOURCE_RECORD_MAX_COUNT;
/// Encoded record ceiling, reserving space for the signed container context.
const MAX_SEGMENT_PAYLOAD_BYTES: u64 = crate::core::storage::pending::MAX_PAYLOAD_BYTES;

#[cfg(test)]
fn test_record_payload_bytes(
    records: &[IndexRecord],
    device: DeviceId,
    time_ms: u64,
) -> Result<u64> {
    let commit = crate::core::index::RecordCommit {
        commit_time_ms: time_ms,
    };
    records.iter().try_fold(0u64, |bytes, record| {
        let body = crate::core::index::encode_record_body(record, device)?;
        Ok(bytes + crate::core::storage::pending::wire_length(&body, commit))
    })
}

/// File brief information for listing files.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileBrief {
    /// File path in the vault
    pub path: String,
    /// File size in bytes
    #[serde(rename = "size_bytes")]
    pub size: u64,
    /// The file exists only on this device and is never synchronized.
    #[serde(default)]
    pub local_only: bool,
}

impl FileBrief {
    /// Create a new FileBrief
    pub fn new(path: String, size: u64) -> Self {
        Self {
            path,
            size,
            local_only: false,
        }
    }

    /// Get the file name (last component of path)
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    /// Get the parent directory path; `None` at the root.
    pub fn parent(&self) -> Option<&str> {
        self.path.rsplit_once('/').map(|(parent, _)| parent)
    }
}

/// One head shown for a path: a concurrent version of the file, or the
/// a head of another file contending for the same path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadInfo {
    /// File the head belongs to.
    pub file: FileId,
    /// The head version.
    pub version: VersionId,
    /// Device that published it.
    pub origin_device: DeviceId,
    /// That device's member name, when known.
    pub origin_name: Option<String>,
    /// Publication time, Unix epoch milliseconds.
    pub time_ms: u64,
    /// Whether the head deletes its file.
    pub is_tombstone: bool,
}

/// Metadata of the file shown at a path, without reading content.
#[derive(Debug, Clone)]
pub struct FileInfo {
    /// Vault path.
    pub path: String,
    /// Stable file identity.
    pub file: FileId,
    /// The shown version.
    pub version: VersionId,
    /// File size in bytes.
    pub size: u64,
    /// Modification time, signed Unix epoch nanoseconds.
    pub mtime_ns: i64,
    /// Executable permission, best effort.
    pub executable: bool,
    /// Content encryption algorithm.
    pub encryption: EncryptionAlgorithm,
    /// Shown version first, then other heads; one entry means no conflict.
    pub heads: Vec<HeadInfo>,
    /// Concurrent heads besides the shown one, plus a shadowing directory.
    pub conflict_count: usize,
    /// The file exists only on this device and is never synchronized.
    pub local_only: bool,
    /// Lowercase `type/subtype` of the shown version.
    pub content_type: String,
    /// Open attributes of the shown version, sorted by key.
    pub attributes: Vec<Attribute>,
}

impl FileInfo {
    /// Concurrent heads besides the shown one, including path contenders.
    pub fn conflict_count(&self) -> usize {
        self.conflict_count
    }
}

/// Vault information
#[derive(Debug, Clone)]
pub struct VaultInfo {
    /// Vault path
    pub path: PathBuf,
    /// Version number
    pub version: &'static str,
    /// Whether unlocked
    pub unlocked: bool,
    /// Local key wrapping algorithm.
    pub algorithm: EncryptionAlgorithm,
    /// Content-addressed storage hash algorithm.
    pub hash_algorithm: HashAlgorithm,
}

/// Choices made once, when a vault is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultCreateOptions {
    /// Generate a recovery key and return it once.
    pub recovery_key: bool,
    /// Self-describing files next to the vault data; written by default.
    pub description: crate::core::format::DescriptionOptions,
}

impl Default for VaultCreateOptions {
    fn default() -> Self {
        Self {
            recovery_key: false,
            description: crate::core::format::DescriptionOptions::default(),
        }
    }
}

pub(in crate::core) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

/// Signed Unix epoch nanoseconds of a system time, saturating at the `i64`
/// range; times before the epoch are negative.
pub fn system_time_to_epoch_ns(time: std::time::SystemTime) -> i64 {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_nanos()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_nanos())
            .map(|nanos| nanos.saturating_neg())
            .unwrap_or(i64::MIN),
    }
}

/// System time of signed Unix epoch nanoseconds; `None` when the host clock
/// cannot represent it.
pub fn epoch_ns_to_system_time(nanos: i64) -> Option<std::time::SystemTime> {
    let magnitude = std::time::Duration::from_nanos(nanos.unsigned_abs());
    if nanos < 0 {
        std::time::UNIX_EPOCH.checked_sub(magnitude)
    } else {
        std::time::UNIX_EPOCH.checked_add(magnitude)
    }
}

pub(in crate::core) fn now_ns() -> i64 {
    system_time_to_epoch_ns(std::time::SystemTime::now())
}

/// Strip a leading slash while preserving exact stored Unicode bytes.
pub(in crate::core) fn canonical(path: &str) -> Result<String> {
    let exact = path.trim_start_matches('/');
    crate::core::index::validate_path(exact)?;
    Ok(exact.to_owned())
}

/// Directory path with exact stored bytes; the root is `""`.
pub(in crate::core) fn canonical_dir(path: &str) -> Result<String> {
    let exact = path.trim_matches('/');
    if exact.is_empty() {
        return Ok(String::new());
    }
    crate::core::index::validate_path(exact)?;
    Ok(exact.to_owned())
}

fn nfc(path: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    if unicode_normalization::is_nfc(path) {
        path.to_owned()
    } else {
        path.nfc().collect()
    }
}

/// Resolve a caller's spelling against exact stored bytes before trying NFC.
fn existing_path(inner: &VaultInner, path: &str) -> Result<String> {
    let exact = canonical(path)?;
    let normalized = nfc(&exact);
    if normalized == exact {
        crate::core::index::validate_path(&normalized)?;
        return Ok(normalized);
    }
    if inner.locate_file(&exact)?.is_some() || inner.directory_exists(&exact)? {
        return Ok(exact);
    }
    crate::core::index::validate_path(&normalized)?;
    Ok(normalized)
}

fn existing_path_in_tx(tx: &impl TxRead, path: &str) -> Result<String> {
    let exact = canonical(path)?;
    let normalized = nfc(&exact);
    if normalized == exact {
        crate::core::index::validate_path(&normalized)?;
        return Ok(normalized);
    }
    if live_file(tx, &exact)?.is_some()
        || local_entries::by_path(tx, &exact)?.is_some()
        || local_only::directory_exists(tx, &exact)?
    {
        return Ok(exact);
    }
    crate::core::index::validate_path(&normalized)?;
    Ok(normalized)
}

/// Preserve an exact existing destination; normalize a newly chosen name.
fn destination_path(inner: &VaultInner, path: &str) -> Result<String> {
    let exact = canonical(path)?;
    let normalized = nfc(&exact);
    if normalized == exact {
        crate::core::index::validate_path(&normalized)?;
        return Ok(normalized);
    }
    if inner.locate_file(&exact)?.is_some() || inner.directory_exists(&exact)? {
        return Ok(exact);
    }
    crate::core::index::validate_path(&normalized)?;
    Ok(normalized)
}

fn existing_directory_path(inner: &VaultInner, path: &str) -> Result<String> {
    let exact = canonical_dir(path)?;
    if exact.is_empty() {
        return Ok(exact);
    }
    let normalized = nfc(&exact);
    if normalized == exact {
        crate::core::index::validate_path(&normalized)?;
        return Ok(normalized);
    }
    if inner.directory_exists(&exact)? || inner.locate_file(&exact)?.is_some() {
        return Ok(exact);
    }
    crate::core::index::validate_path(&normalized)?;
    Ok(normalized)
}

/// Fails unless the inner reader yields exactly the expected length.
struct ExactLengthReader<R> {
    inner: R,
    remaining_bytes: u64,
}

impl<R: std::io::Read> std::io::Read for ExactLengthReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        if count == 0 && self.remaining_bytes != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "The copy source ended early",
            ));
        }
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(count as u64)
            .ok_or_else(|| std::io::Error::other("The copy source grew while it was read"))?;
        Ok(count)
    }
}

// ---------------------------------------------------------------- content keys

/// Unit identity and encryption keys of one subtree, revoked with the unlock
/// generation. A unit is opened with the epoch its locator names first, then
/// with every other epoch key this device holds.
pub(in crate::core) struct UnitKeys {
    vault: VaultId,
    subtree: SubtreeId,
    /// `K_unit(S)`.
    names: Arc<crate::core::crypto::memory::RevocableKey>,
    /// The device-local key that names local-only units, so they never share
    /// an identity with shared content.
    local_names: Arc<crate::core::crypto::memory::RevocableKey>,
    /// `K_unit_root` and the device-local root, from which the keys of
    /// another subtree are derived when a copy states that subtree.
    roots: Arc<UnitRoots>,
    /// Whether new units take local-only names.
    local: bool,
    /// Epoch keys, the current epoch first.
    epochs: Vec<(KeyEpoch, Arc<crate::core::crypto::memory::RevocableKey>)>,
    /// The compression context of the write these keys seal for, created
    /// by its first unit and dropped with the keys.
    frames: std::sync::Mutex<Option<crate::core::index::content_frame::FrameWriter>>,
}

impl UnitKeys {
    /// Clone the shared `mlock`-backed key handles with a fresh per-writer
    /// compression context so a batch does not exhaust `RLIMIT_MEMLOCK`.
    pub(in crate::core) fn clone_shared(&self) -> Self {
        Self {
            vault: self.vault,
            subtree: self.subtree,
            names: Arc::clone(&self.names),
            local_names: Arc::clone(&self.local_names),
            roots: Arc::clone(&self.roots),
            local: self.local,
            epochs: self
                .epochs
                .iter()
                .map(|(epoch, key)| (*epoch, Arc::clone(key)))
                .collect(),
            frames: std::sync::Mutex::new(None),
        }
    }
}

/// The roots every subtree's naming keys derive from.
pub(in crate::core) struct UnitRoots {
    identity: Arc<crate::core::crypto::memory::RevocableKey>,
    local: Arc<crate::core::crypto::memory::RevocableKey>,
}

/// `K_unit(S)` and the device-local naming key of subtree `S`.
fn subtree_names(
    roots: &UnitRoots,
    subtree: SubtreeId,
) -> Result<(
    Arc<crate::core::crypto::memory::RevocableKey>,
    Arc<crate::core::crypto::memory::RevocableKey>,
)> {
    let names = crate::core::index::subtree_key_from_root(&**roots.identity.borrow()?, &subtree);
    let names = crate::core::crypto::memory::RevocableKey::new(&names)?;
    let mut local_input = Zeroizing::new([0; 48]);
    local_input[..32].copy_from_slice(&**roots.local.borrow()?);
    local_input[32..].copy_from_slice(&subtree.0);
    let local_names =
        crate::core::crypto::memory::RevocableKey::new(&Zeroizing::new(blake3::derive_key(
            crate::core::format::labels::LOCAL_UNIT_IDENTITY,
            &*local_input,
        )))?;
    Ok((names, local_names))
}

impl UnitKeys {
    /// The keys of another subtree, sharing these epoch keys. They are
    /// derived for one check and dropped with it.
    fn in_subtree(&self, subtree: SubtreeId) -> Result<Self> {
        let (names, local_names) = subtree_names(&self.roots, subtree)?;
        Ok(Self {
            vault: self.vault,
            subtree,
            names,
            local_names,
            roots: self.roots.clone(),
            local: self.local,
            epochs: self.epochs.clone(),
            frames: std::sync::Mutex::new(None),
        })
    }

    fn epoch_key(
        &self,
        epoch: KeyEpoch,
    ) -> Result<std::sync::RwLockReadGuard<'_, crate::core::crypto::memory::RevocableKeyMaterial>>
    {
        self.epochs
            .iter()
            .find(|(candidate, _)| *candidate == epoch)
            .ok_or_else(|| Error::Corrupted("Content unit uses an unknown key epoch".into()))?
            .1
            .borrow()
    }

    /// The identity a new unit of this plaintext takes.
    pub(in crate::core) fn unit_id(&self, plaintext: &[u8]) -> Result<UnitId> {
        self.named_by(plaintext, self.local)
    }

    fn named_by(&self, plaintext: &[u8], local: bool) -> Result<UnitId> {
        let key = if local {
            self.local_names.borrow()?
        } else {
            self.names.borrow()?
        };
        Ok(crate::core::index::UnitSubtreeKey::from_bytes(**key).unit_id(plaintext))
    }

    /// The same keys, naming new units for a local-only file when `local`.
    pub(in crate::core) fn for_local(mut self, local: bool) -> Self {
        self.local = local;
        self
    }

    /// The epoch and subtree a unit sealed now under `epoch` takes, with the
    /// scheme a unit that does not compress gets. A copy under any scheme
    /// this build opens serves a write of the same epoch and subtree.
    pub(in crate::core) fn encryption(&self, epoch: KeyEpoch) -> UnitEncryption {
        UnitEncryption {
            scheme: ContentScheme::CURRENT,
            epoch,
            subtree: self.subtree,
        }
    }

    /// Unit keys of `subtree` from fixed key material, for format vectors.
    #[cfg(test)]
    pub(in crate::core) fn for_test(
        vault: VaultId,
        master: &[u8; 32],
        local: &[u8; 32],
        epochs: &[[u8; 32]],
        subtree: SubtreeId,
    ) -> Result<Self> {
        let roots = Arc::new(UnitRoots {
            identity: crate::core::crypto::memory::RevocableKey::new(
                &crate::core::index::UnitIdentityKey::from_master(master)?.root_bytes(),
            )?,
            local: crate::core::crypto::memory::RevocableKey::new(local)?,
        });
        let (names, local_names) = subtree_names(&roots, subtree)?;
        let epochs = epochs
            .iter()
            .map(|key| {
                Ok((
                    KeyEpoch::for_key(key),
                    crate::core::crypto::memory::RevocableKey::new(key)?,
                ))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            vault,
            subtree,
            names,
            local_names,
            roots,
            local: false,
            epochs,
            frames: std::sync::Mutex::new(None),
        })
    }

    /// Every key these unit keys hold, for tests that check revocation.
    #[cfg(test)]
    pub(in crate::core) fn revocable_keys(
        &self,
    ) -> Vec<Arc<crate::core::crypto::memory::RevocableKey>> {
        [self.names.clone(), self.local_names.clone()]
            .into_iter()
            .chain(self.epochs.iter().map(|(_, key)| key.clone()))
            .collect()
    }

    /// Encrypt one plaintext unit under the given epoch (see
    /// [`Self::seal_named`]).
    pub(in crate::core) fn seal(
        &self,
        epoch: KeyEpoch,
        plaintext: Vec<u8>,
    ) -> Result<(UnitRef, UnitEncryption, Vec<u8>)> {
        let id = self.unit_id(&plaintext)?;
        self.seal_named(epoch, id, plaintext)
    }

    /// Encrypt one plaintext unit whose identity the caller already computed,
    /// and say how. The unit is compressed once at level 3; it is stored
    /// under scheme 2 when its frame fits nine tenths of the plaintext, and
    /// under scheme 1 otherwise (FORMAT 6.8). The plaintext is zeroed when a
    /// frame replaces it.
    pub(in crate::core) fn seal_named(
        &self,
        epoch: KeyEpoch,
        id: UnitId,
        mut plaintext: Vec<u8>,
    ) -> Result<(UnitRef, UnitEncryption, Vec<u8>)> {
        let plain_len = u32::try_from(plaintext.len())
            .ok()
            .filter(|length| *length != 0 && *length <= MAX_UNIT_PLAINTEXT_BYTES)
            .ok_or_else(|| Error::Other("Content unit exceeds the format limit".into()))?;
        let (scheme, mut plaintext) = match self.compress(&plaintext)? {
            Some(mut frame) => {
                zeroize::Zeroize::zeroize(&mut plaintext);
                (ContentScheme::V2, std::mem::take(&mut *frame))
            }
            None => (ContentScheme::V1, plaintext),
        };
        let cipher = ContentCipher::new(EncryptionAlgorithm::XChaCha20Poly1305);
        plaintext
            .try_reserve_exact(cipher.nonce_size() + cipher.tag_size())
            .map_err(|error| {
                Error::encryption(format!("Cannot reserve packed unit overhead: {error}"))
            })?;
        let key =
            crate::core::index::unit_key(scheme, &**self.epoch_key(epoch)?, &self.subtree, &id);
        let (nonce, mut ciphertext) = cipher.encrypt_owned_with_aad(
            plaintext,
            &crate::core::index::unit_aad(scheme, &self.vault, &self.subtree, &epoch, &id),
            &key,
        )?;
        let ciphertext_len = ciphertext.len();
        ciphertext.resize(ciphertext_len + nonce.len(), 0);
        ciphertext.copy_within(..ciphertext_len, nonce.len());
        ciphertext[..nonce.len()].copy_from_slice(&nonce);
        Ok((
            UnitRef { id, plain_len },
            UnitEncryption {
                scheme,
                epoch,
                subtree: self.subtree,
            },
            ciphertext,
        ))
    }

    /// One frame of `plaintext` when it fits the writer's capacity, from
    /// this write's compression context.
    fn compress(&self, plaintext: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let mut frames = self
            .frames
            .lock()
            .map_err(|_| Error::Locked("Compression context poisoned".into()))?;
        if frames.is_none() {
            *frames = Some(crate::core::index::content_frame::FrameWriter::new()?);
        }
        Ok(frames
            .as_mut()
            .and_then(|writer| writer.compress(plaintext)))
    }

    /// Decrypt one unit and check that its plaintext is the named unit. The
    /// copy states no encryption, so every scheme this build opens is tried
    /// under the hinted epoch first, then every other epoch key held.
    pub(in crate::core) fn open(
        &self,
        unit: &UnitRef,
        ciphertext: Vec<u8>,
        hint: Option<KeyEpoch>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        // A closed vault revokes its keys: report that, not a damaged unit.
        drop(self.names.borrow()?);
        let decrypt = crate::core::performance::DECRYPT.begin();
        let opened = self.probe(&unit.id, Some(unit.plain_len), &ciphertext, hint);
        decrypt.finish(
            opened.is_ok(),
            opened
                .as_ref()
                .map_or(0, |(_, plaintext)| plaintext.len() as u64),
        );
        opened.map(|(_, plaintext)| plaintext)
    }

    /// Open a copy that states no encryption: every held epoch, the hinted
    /// one first, under every scheme this build opens. Only a copy with no
    /// stated encryption is probed; a stated one opens under exactly that.
    fn probe(
        &self,
        unit: &UnitId,
        plain_len: Option<u32>,
        ciphertext: &[u8],
        hint: Option<KeyEpoch>,
    ) -> Result<(UnitEncryption, Zeroizing<Vec<u8>>)> {
        let order = hint.into_iter().chain(
            self.epochs
                .iter()
                .map(|(epoch, _)| *epoch)
                .filter(|epoch| Some(*epoch) != hint),
        );
        for epoch in order {
            let Ok(epoch_key) = self.epoch_key(epoch) else {
                continue;
            };
            for scheme in ContentScheme::OPENED {
                let encryption = UnitEncryption {
                    scheme,
                    epoch,
                    subtree: self.subtree,
                };
                if let Ok(plaintext) =
                    self.open_under(unit, plain_len, encryption, ciphertext, &epoch_key)
                {
                    return Ok((encryption, plaintext));
                }
            }
        }
        Err(Error::Corrupted(
            "Content unit does not decrypt to its identity".into(),
        ))
    }

    /// Open one copy under exactly `encryption`, which must name this
    /// subtree. The plaintext must be 1 B to the unit limit, have
    /// `plain_len` when a reference gives one, and be the named unit under
    /// this subtree's shared or device-local identity key.
    fn open_under(
        &self,
        unit: &UnitId,
        plain_len: Option<u32>,
        encryption: UnitEncryption,
        ciphertext: &[u8],
        epoch_key: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if encryption.subtree != self.subtree {
            return Err(Error::Corrupted(
                "Content unit copy belongs to another subtree".into(),
            ));
        }
        let scheme = encryption.scheme;
        let cipher = ContentCipher::new(EncryptionAlgorithm::XChaCha20Poly1305);
        let nonce_len = cipher.nonce_size();
        // Scheme 1 stores the plaintext itself: with a reference its copy
        // has exactly the plaintext length plus nonce and tag. A scheme 2
        // frame is strictly shorter than its content (FORMAT 6.8), so its
        // copy is strictly shorter than that. Checking the length first
        // refuses only copies the frame checks would refuse after the AEAD,
        // and lets a copy that states no encryption cost one AEAD per epoch
        // whatever the number of schemes this build opens.
        if let Some(length) = plain_len {
            let scheme_one_len = u64::from(length) + scheme.overhead_bytes();
            let fits = match scheme {
                ContentScheme::V1 => ciphertext.len() as u64 == scheme_one_len,
                ContentScheme::V2 => (ciphertext.len() as u64) < scheme_one_len,
                _ => true,
            };
            if !fits {
                return Err(Error::Corrupted("Content unit length differs".into()));
            }
        }
        let nonce: [u8; 24] = crate::core::helpers::try_bytes_into(
            ciphertext
                .get(..nonce_len)
                .ok_or_else(|| Error::Corrupted("Truncated packed unit nonce".into()))?,
        )?;
        let mut encoded = Zeroizing::new(ciphertext[nonce_len..].to_vec());
        let key = crate::core::index::unit_key(scheme, epoch_key, &self.subtree, unit);
        cipher.decrypt_in_place_with_aad(
            &mut encoded,
            &nonce,
            &crate::core::index::unit_aad(
                scheme,
                &self.vault,
                &self.subtree,
                &encryption.epoch,
                unit,
            ),
            &key,
        )?;
        // Scheme 2 holds one frame of the plaintext, checked before its
        // output is allocated; a scheme this build does not open was refused
        // before any decryption.
        let plaintext = match scheme {
            ContentScheme::V1 => encoded,
            ContentScheme::V2 => crate::core::index::content_frame::decode(&encoded, plain_len)?,
            _ => {
                return Err(Error::UnsupportedContentScheme(scheme.code()));
            }
        };
        if plaintext.is_empty()
            || plaintext.len() > MAX_UNIT_PLAINTEXT_BYTES as usize
            || plain_len.is_some_and(|length| plaintext.len() != length as usize)
            || (self.named_by(&plaintext, false)? != *unit
                && self.named_by(&plaintext, true)? != *unit)
        {
            return Err(Error::Corrupted(
                "Content unit does not decrypt to its identity".into(),
            ));
        }
        Ok(plaintext)
    }

    /// How a ciphertext of the named unit is encrypted, found by opening it.
    pub(in crate::core) fn encryption_of(
        &self,
        unit: &UnitId,
        ciphertext: &[u8],
    ) -> Result<UnitEncryption> {
        drop(self.names.borrow()?);
        self.probe(unit, None, ciphertext, None)
            .map(|(encryption, _)| encryption)
    }

    /// Whether the bytes are a ciphertext of the named unit under any
    /// encryption these keys open.
    pub(in crate::core) fn check(&self, unit: &UnitId, ciphertext: &[u8]) -> Result<()> {
        self.encryption_of(unit, ciphertext).map(drop)
    }

    /// Open one candidate copy of a unit for a reader of this subtree. A
    /// copy that states its encryption opens only under exactly that, and
    /// only when it names this subtree, the scheme is one this build opens
    /// and the epoch key is held; a copy that states none is tried under
    /// every held epoch and every scheme this build opens. The plaintext
    /// must have the referenced length and identity. Any refusal leaves the
    /// reader to try the next candidate.
    pub(in crate::core) fn open_candidate(
        &self,
        unit: &UnitRef,
        stated: crate::core::storage::StatedEncryption,
        ciphertext: &[u8],
    ) -> Result<(UnitEncryption, Zeroizing<Vec<u8>>)> {
        drop(self.names.borrow()?);
        let decrypt = crate::core::performance::DECRYPT.begin();
        let opened = match stated {
            Some(encryption) => self
                .open_stated(&unit.id, Some(unit.plain_len), encryption, ciphertext)
                .map(|plaintext| (encryption, plaintext)),
            None => self.probe(&unit.id, Some(unit.plain_len), ciphertext, None),
        };
        decrypt.finish(
            opened.is_ok(),
            opened
                .as_ref()
                .map_or(0, |(_, plaintext)| plaintext.len() as u64),
        );
        opened
    }

    /// Open a copy under the encryption its location states: never under
    /// another scheme, epoch or subtree.
    fn open_stated(
        &self,
        unit: &UnitId,
        plain_len: Option<u32>,
        encryption: UnitEncryption,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if encryption.subtree != self.subtree {
            return Err(Error::Corrupted(
                "Content unit copy belongs to another subtree".into(),
            ));
        }
        if !encryption.scheme.is_opened() {
            // A newer build may open it: report that, not a damaged copy.
            return Err(Error::UnsupportedContentScheme(encryption.scheme.code()));
        }
        let key = self.epoch_key(encryption.epoch)?;
        self.open_under(unit, plain_len, encryption, ciphertext, &key)
    }

    /// Whether the bytes are a ciphertext of the named unit under exactly
    /// `encryption`. Another copy of the same unit may use another epoch,
    /// scheme or subtree; these bytes are not tried under them. Without a
    /// reference the plaintext length is the one the copy decodes to.
    pub(in crate::core) fn check_as(
        &self,
        unit: &UnitId,
        encryption: UnitEncryption,
        ciphertext: &[u8],
    ) -> Result<()> {
        self.open_stated(unit, None, encryption, ciphertext)
            .map(drop)
    }
}

impl crate::core::storage::UnitVerifier for UnitKeys {
    fn verify(
        &self,
        unit: &UnitId,
        stated: crate::core::storage::StatedEncryption,
        ciphertext: &[u8],
    ) -> Result<crate::core::storage::StatedEncryption> {
        // A stated subtree is checked under that subtree's keys: the copy
        // is admitted for what it is, and each reader accepts only copies
        // of its own subtree.
        let encryption = match stated {
            Some(encryption) => encryption,
            None => self.encryption_of(unit, ciphertext)?,
        };
        if encryption.subtree == self.subtree {
            self.check_as(unit, encryption, ciphertext)?;
        } else {
            self.in_subtree(encryption.subtree)?
                .check_as(unit, encryption, ciphertext)?;
        }
        Ok(Some(encryption))
    }
}

/// Read and authenticate one unit, fetching it when absent locally.
///
/// Every candidate copy, held or fetched, is opened under the body's subtree
/// keys and must give the referenced plaintext length and identity. A copy
/// of another subtree, under an unavailable scheme or epoch, that fails to
/// decrypt or that is not the unit moves the read on to the next candidate;
/// the read fails only when none is left.
pub(in crate::core) fn read_unit(
    cas: &ContentAddressedStorage,
    body: &ContentBody,
    index: usize,
    keys: &UnitKeys,
) -> Result<Zeroizing<Vec<u8>>> {
    let unit = body
        .units
        .get(index)
        .ok_or_else(|| Error::Corrupted("Content unit index is missing".into()))?;
    if body.subtree != keys.subtree {
        return Err(Error::Corrupted(
            "Content keys belong to another subtree".into(),
        ));
    }
    let load = crate::core::performance::CONTENT_LOAD.begin();
    let mut plaintext = None;
    let loaded = cas.get_unit(&unit.id, &mut |stated, ciphertext| {
        let (encryption, opened) = keys.open_candidate(unit, stated, ciphertext)?;
        plaintext = Some(opened);
        Ok(Some(encryption))
    });
    load.finish(
        matches!(&loaded, Ok(Some(_))),
        loaded
            .as_ref()
            .ok()
            .and_then(|value| value.as_ref())
            .map_or(0, |value| value.len() as u64),
    );
    match loaded? {
        Some(_) => plaintext.ok_or(Error::ContentUnavailable),
        None => {
            if cas.is_unit_expired(&unit.id)? {
                Err(Error::ContentExpired)
            } else {
                Err(Error::ContentUnavailable)
            }
        }
    }
}

/// Consume a streaming chunk so encryption reuses its allocation.
fn seal_owned_unit(
    cas: &ContentAddressedStorage,
    plaintext: Vec<u8>,
    keys: &UnitKeys,
    epoch: KeyEpoch,
) -> Result<UnitRef> {
    let (unit, _, ciphertext) = keys.seal(epoch, plaintext)?;
    cas.put_staged_chunk(&unit.id, &ciphertext)?;
    Ok(unit)
}

/// Pin an authenticated runtime body without a persistent reference transaction.
pub(in crate::core) fn pin_runtime_units(
    cas: &ContentAddressedStorage,
    units: &[UnitRef],
) -> Result<()> {
    cas.pin_runtime_chunks(&units.iter().map(|unit| unit.id).collect::<Vec<_>>())
}

pub(in crate::core) fn release_runtime_units(cas: &ContentAddressedStorage, units: &[UnitRef]) {
    if cas
        .unpin_runtime_chunks(&units.iter().map(|unit| unit.id).collect::<Vec<_>>())
        .is_err()
    {
        tracing::warn!(
            error_code = "runtime_pin_cleanup_failed",
            "Runtime content pins await cleanup until reopen"
        );
    }
}

// -------------------------------------------------------------- password wrap

const LOCAL_WRAP_AAD: &[u8] = crate::core::format::labels::LOCAL_SECRETS.as_bytes();

fn local_secrets(device_seed: &[u8; 32], local_key: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let mut secrets = Zeroizing::new([0u8; 64]);
    secrets[..32].copy_from_slice(device_seed);
    secrets[32..].copy_from_slice(local_key);
    secrets
}

pub(in crate::core) fn unlock_vault_config(
    config: &VaultConfig,
    password: &str,
) -> Result<(KeyManager, Zeroizing<[u8; 64]>)> {
    crate::core::crypto::memory::harden_process_memory()?;
    if config.password_wrap.is_empty() {
        return Err(Error::InvalidPassword);
    }
    if config.encryption_algorithm != EncryptionAlgorithm::XChaCha20Poly1305
        || config.kdf_algorithm != KdfAlgorithm::Argon2id
        || config.password_wrap.len() < 16
        || config.nonce.len() != 24
    {
        return Err(Error::Corrupted("Invalid local secrets framing".into()));
    }
    let manager = KeyManager::with_params(Argon2Params {
        m_cost: config.argon2_m_cost,
        t_cost: config.argon2_t_cost,
        parallelism: config.argon2_parallelism,
        output_len: 32,
    });
    let encoded_salt = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&config.salt);
    let salt = SaltString::from_b64(&encoded_salt)
        .map_err(|_| Error::Corrupted("Invalid salt format".into()))?;
    let kek = Zeroizing::new(manager.derive_kek(password, &salt)?);
    let aad = local_wrap_aad(config.encryption_algorithm);
    let plain = Zeroizing::new(
        ContentCipher::new(config.encryption_algorithm)
            .decrypt_with_aad(&config.password_wrap, &config.nonce, &aad, &kek)
            .map_err(|_| Error::InvalidPassword)?,
    );
    Ok((
        manager,
        crate::core::wire::local::decode_local_secrets(&plain)?,
    ))
}

fn local_wrap_aad(algorithm: EncryptionAlgorithm) -> Vec<u8> {
    let mut aad = LOCAL_WRAP_AAD.to_vec();
    aad.push(0);
    aad.extend_from_slice(&algorithm.id().to_be_bytes());
    aad
}

fn encoded_local_secrets(secrets: &[u8; 64]) -> Result<Zeroizing<Vec<u8>>> {
    let seed = Zeroizing::new(crate::core::helpers::try_bytes_into(&secrets[..32])?);
    let key = Zeroizing::new(crate::core::helpers::try_bytes_into(&secrets[32..])?);
    Ok(crate::core::wire::local::encode_local_secrets(&seed, &key))
}

fn random_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    crate::core::crypto::fill_random_infallible(&mut *key);
    key
}

/// Replaces only the password wrap, preserving the independent recovery wrap.
fn password_config(
    password: &str,
    secrets: &[u8; 64],
    previous: Option<&VaultConfig>,
) -> Result<(KeyManager, VaultConfig)> {
    let manager = KeyManager::new();
    let salt = manager.generate_salt();
    let kek = Zeroizing::new(manager.derive_kek(password, &salt)?);
    let plaintext = encoded_local_secrets(secrets)?;
    let wrapped = crate::core::wire::keys::seal_aead(
        &kek,
        &plaintext,
        crate::core::format::labels::LOCAL_SECRETS,
        &[],
        crate::core::crypto::AlgorithmScope::LocalAead,
    )?;
    let params = manager.argon2_params();
    let config = VaultConfig {
        password_wrap: wrapped.ciphertext,
        nonce: wrapped.nonce,
        salt: salt.to_salt().as_ref().to_vec(),
        argon2_m_cost: params.m_cost,
        argon2_t_cost: params.t_cost,
        argon2_parallelism: params.parallelism,
        encryption_algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
        kdf_algorithm: KdfAlgorithm::Argon2id,
        recovery_wrap: previous
            .map(|c| c.recovery_wrap.clone())
            .unwrap_or_default(),
        recovery_pk: previous.and_then(|c| c.recovery_pk),
    };
    Ok((manager, config))
}

fn validate_version_identities<K: std::ops::Deref<Target = [u8; 32]>>(
    genesis_key_epoch: KeyEpoch,
    keys: &BTreeMap<KeyEpoch, K>,
    records: &[IndexRecord],
) -> Result<()> {
    if !records
        .iter()
        .any(|record| matches!(record, IndexRecord::Version(_)))
    {
        return Ok(());
    }
    let master = keys
        .get(&genesis_key_epoch)
        .ok_or_else(|| Error::Corrupted("Master key is missing".into()))?;
    let key = crate::core::index::ObjectIdentityKey::from_master(master)?;
    for record in records {
        if let IndexRecord::Version(version) = record {
            key.verify(&version.identity, version.file)?;
        }
    }
    Ok(())
}

/// Immutable shared identity of an existing path entry, including a tombstone.
fn path_identity(tx: &impl TxRead, file: FileId) -> Result<crate::core::index::ObjectIdentity> {
    let state = tx
        .file_state(&file)?
        .ok_or_else(|| Error::Corrupted("Path identity is missing".into()))?;
    let version = tx
        .version(&state.current)?
        .ok_or_else(|| Error::Corrupted("Path identity version is missing".into()))?;
    if version.record.identity.namespace_kind != crate::core::index::NamespaceKind::Path {
        return Err(Error::Corrupted(
            "Object identity used through a path adapter".into(),
        ));
    }
    Ok(version.record.identity)
}

fn path_version(
    tx: &impl TxRead,
    file: FileId,
    parents: Vec<VersionId>,
    path: String,
    body: VersionBody,
) -> Result<VersionRecord> {
    let parents = bounded_parents(tx, parents)?;
    VersionRecord::new_with_identity(file, parents, path, body, path_identity(tx, file)?)
}

/// Writer rule: a version names at most `MAX_VERSION_PARENTS` heads. This
/// device's own versions come first; the heads left out stay heads, and a
/// later write names them.
pub(in crate::core) fn bounded_parents(
    tx: &impl TxRead,
    mut parents: Vec<VersionId>,
) -> Result<Vec<VersionId>> {
    parents.sort();
    parents.dedup();
    if parents.len() <= crate::core::index::MAX_VERSION_PARENTS {
        return Ok(parents);
    }
    let own = DeviceKey::from_seed(&tx.identity()?.device_seed)?.device_id();
    let mut ranked = Vec::with_capacity(parents.len());
    for parent in parents {
        let foreign = tx
            .version(&parent)?
            .is_none_or(|stored| stored.device != own);
        ranked.push((foreign, parent));
    }
    ranked.sort();
    ranked.truncate(crate::core::index::MAX_VERSION_PARENTS);
    let mut chosen: Vec<_> = ranked.into_iter().map(|(_, parent)| parent).collect();
    chosen.sort();
    Ok(chosen)
}

// ------------------------------------------------------------------ the vault

/// Encrypted vault
///
/// High-level API interface for CipherFS.
#[derive(Clone)]
pub struct Vault {
    publisher_owner: Option<Arc<publisher::PublisherOwner>>,
    path: PathBuf,
    inner: Arc<Mutex<VaultInner>>,
    writes: Arc<streaming::WriteAdmission>,
    audit: Arc<crate::core::audit::manager::AuditManager>,
}

/// Secrets and caches of an unlocked vault.
enum CommitPreparation<'a> {
    None,
    Retirement(Option<&'a mut dyn FnMut(&WriteTx<'_>) -> Result<()>>),
    Policy(crate::core::storage::policy_candidates::Plan),
    AtomicLocal(&'a mut dyn FnMut(&WriteTx<'_>) -> Result<()>),
}

struct VaultInner {
    publisher_signal: Arc<publisher::PublisherSignal>,
    pending_observation: Option<pending::PendingObservation>,
    historical_candidate_sources_audited: bool,
    db: MetadataStore,
    cas: Arc<ContentAddressedStorage>,
    chunker: ChunkingStrategy,
    write_options: VaultWriteOptions,
    remote_packs: std::collections::BTreeMap<remote_packs::OpenPackKey, remote_packs::OpenPack>,
    staged_publication_pending: bool,
    staging_space: Arc<staging_space::StagingSpace>,
    full_storage_io: Arc<Mutex<()>>,
    full_storage_pending: bool,
    full_storage_configured: bool,
    checkpoint_inputs: BTreeMap<u64, checkpoint_publication::inputs::InputBuildLease>,
    handles: handles::HandleRegistry,
    return_pins: std::collections::BTreeSet<[u8; 32]>,
    server_heat: BTreeMap<FileId, server_cache::Heat>,
    content_activity: Arc<content_activity::ContentActivity>,
    content_io: Arc<streaming::WriteAdmission>,
    content_keys: Mutex<Vec<std::sync::Weak<crate::core::crypto::memory::RevocableKey>>>,
    /// Authenticated range-read plaintext of this unlock generation only.
    unit_cache: Arc<unit_cache::UnitPlaintextCache>,
    /// Page tables of recently range-read versions.
    page_tables: Arc<range::PageOffsetCache>,
    device: Option<DeviceKey>,
    device_id: DeviceId,
    device_name: String,
    vault_id: VaultId,
    trust_anchor: crate::core::index::membership::TrustAnchor,
    genesis_key_epoch: KeyEpoch,
    epoch_keys: RetainedEpochKeys,
    index_keys: RetainedEpochKeys,
    epoch_key_pool: crate::core::crypto::memory::KeyPool,
    /// Unapplied ciphertexts used only for complete key-proof validation.
    pending_key_segments: BTreeMap<(DeviceId, u64), Vec<u8>>,
    format_blocks: BTreeMap<DeviceId, sync::FormatBlock>,
    /// Vault-wide upgrade stop format recorded from a verified `u/` notice or
    /// archived upgrade chain before the upgrade anchor is admitted locally.
    format_stop_required: Option<u32>,
    /// Memo of the admitted head's approved upgrade, keyed by the head hash. The
    /// chain stays the only source: see `approved_upgrade_format` in `sync.rs`.
    approved_upgrade: std::cell::Cell<Option<([u8; 32], u32)>>,
    current_epoch: KeyEpoch,
    membership: MembershipView,
    frozen_membership_cache:
        std::cell::RefCell<crate::core::index::membership::finality::FrozenMembershipCache>,
    checkpoint_authority_cache:
        std::cell::RefCell<checkpoint_publication::importer::AuthorityCache>,
    authority_headers: std::cell::RefCell<crate::core::index::segment::AuthenticatedSegmentHeaders>,
    recovery_reclamation_observations:
        BTreeMap<crate::core::StoreId, BTreeMap<ObjectName, recovery::RecoveryFacts>>,
    local_key: crate::core::crypto::memory::LockedKey,
    unlocked: bool,
    sealed: bool,
    /// Revokes ciphertext-serving handles without waiting for the Vault mutex.
    content_access_live: Arc<AccessState>,
    clock: Arc<dyn Clock>,
    /// Weak markers only; sessions own the Vault lease without an Inner cycle.
    /// Compiled local-only rules.
    rules: local_only::RuleCache,
    // Last field: database fields must release before the process lease.
    audit_generation: Option<std::sync::Weak<crate::core::audit::hub::AuditHub>>,
    audit_manager: Arc<crate::core::audit::manager::AuditManager>,
    owner: Arc<Mutex<crate::core::owner::OwnerLease>>,
}

const ENROLLMENT_ANCHOR_HEAD_KEY: &[u8] = b"enrollment-anchor-head/v1";

fn enrollment_anchor_pending(tx: &impl TxRead) -> Result<Option<[u8; 32]>> {
    tx.get_sealed::<Vec<u8>>(Table::Settings, ENROLLMENT_ANCHOR_HEAD_KEY)?
        .map(|bytes| crate::core::helpers::try_bytes_into(&bytes))
        .transpose()
}

impl VaultInner {
    fn owner_lease(&self) -> Result<MutexGuard<'_, crate::core::owner::OwnerLease>> {
        self.owner
            .lock()
            .map_err(|_| Error::Locked("Owner lease is unavailable".into()))
    }
}

impl Drop for VaultInner {
    fn drop(&mut self) {
        self.publisher_signal.stop();
        self.content_access_live.close();
        self.unit_cache.close();
        self.revoke_content_keys();
    }
}

/// Revocation belongs to a generation. A new unseal never revives an old view.
pub(super) struct AccessState {
    live: std::sync::atomic::AtomicBool,
    sealed: std::sync::atomic::AtomicBool,
    peer_members: std::sync::RwLock<std::collections::BTreeSet<DeviceId>>,
    peer_membership_updates_count: std::sync::atomic::AtomicUsize,
}
impl AccessState {
    fn live() -> Self {
        Self {
            live: std::sync::atomic::AtomicBool::new(true),
            sealed: std::sync::atomic::AtomicBool::new(false),
            peer_members: Default::default(),
            peer_membership_updates_count: Default::default(),
        }
    }
    fn sealed() -> Self {
        Self {
            live: std::sync::atomic::AtomicBool::new(false),
            sealed: std::sync::atomic::AtomicBool::new(true),
            peer_members: Default::default(),
            peer_membership_updates_count: Default::default(),
        }
    }
    fn seal(&self) {
        self.sealed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.live.store(false, std::sync::atomic::Ordering::Release);
    }
    fn close(&self) {
        self.sealed
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.live.store(false, std::sync::atomic::Ordering::Release);
    }
    fn check(&self) -> Result<()> {
        if self.live.load(std::sync::atomic::Ordering::Acquire) {
            Ok(())
        } else if self.sealed.load(std::sync::atomic::Ordering::Acquire) {
            Err(Error::Sealed)
        } else {
            Err(Error::Locked("Vault generation is closed".into()))
        }
    }
}

/// A file shown at a path, with its materialized state and current version.
#[derive(Clone)]
pub(in crate::core) struct LiveFile {
    pub(in crate::core) file: FileId,
    pub(in crate::core) state: FileState,
    pub(in crate::core) current: StoredVersion,
}

impl LiveFile {
    pub(in crate::core) fn body(&self) -> Result<&ContentBody> {
        self.current
            .record
            .content()
            .ok_or_else(|| Error::Corrupted("A live file has no content".into()))
    }
}

/// The version a file shows now. Whether a head has expired depends on the
/// applied index at this moment, not on the moment the file was last
/// materialized, so every caller that names the shown version asks here and
/// not at `state.current`.
pub(in crate::core) fn shown_version(tx: &impl TxRead, state: &FileState) -> Result<StoredVersion> {
    if state.heads.len() > 1 {
        return Ok(apply::materialize(tx, &state.heads)?.0);
    }
    tx.version(&state.current)?
        .ok_or_else(|| Error::Corrupted("A current version is missing".into()))
}

/// Live files at a path, the shown one first.
pub(in crate::core) fn live_files_at(tx: &impl TxRead, path: &str) -> Result<Vec<LiveFile>> {
    let Some(entry) = tx.path_entry(path)? else {
        return Ok(Vec::new());
    };
    let mut files = Vec::with_capacity(entry.files.len());
    for file in entry.files {
        let state = tx
            .file_state(&file)?
            .ok_or_else(|| Error::Corrupted("Path index references a missing file".into()))?;
        let current = shown_version(tx, &state)?;
        files.push(LiveFile {
            file,
            state,
            current,
        });
    }
    if files.len() > 1 {
        let candidates: Vec<_> = files
            .iter()
            .map(|live| apply::selection_candidate(tx, &live.current))
            .collect::<Result<_>>()?;
        if let Some((winner, _)) = crate::core::index::select_current(&candidates, &TxCausal(tx)) {
            files.swap(0, winner);
        }
    }
    Ok(files)
}

pub(in crate::core) fn live_file(tx: &impl TxRead, path: &str) -> Result<Option<LiveFile>> {
    Ok(live_files_at(tx, path)?.into_iter().next())
}

fn copy_epoch_keys(keys: &RetainedEpochKeys) -> BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>> {
    keys.iter()
        .map(|(epoch, key)| (*epoch, key.snapshot()))
        .collect()
}

type RetainedEpochKeys = BTreeMap<KeyEpoch, crate::core::crypto::memory::PooledKey>;

/// Test-only: fill each authored version's record contribution, committed at
/// the given time, to exactly the given encoded length with an open field.
#[cfg(all(test, feature = "sync"))]
pub(crate) fn set_test_version_contribution_bytes(target: Option<(usize, u64)>) {
    crate::core::wire::records::TEST_VERSION_CONTRIBUTION_BYTES.set(target);
}

fn retain_epoch_keys(
    keys: &BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
) -> Result<(RetainedEpochKeys, RetainedEpochKeys)> {
    let mut epochs = BTreeMap::new();
    let mut indexes = BTreeMap::new();
    let mut pool = crate::core::crypto::memory::KeyPool::default();
    for (epoch, key) in keys {
        let (epoch_key, index_key) = pool.insert_pair(key, &segment::index_key(key))?;
        epochs.insert(*epoch, epoch_key);
        indexes.insert(*epoch, index_key);
    }
    Ok((epochs, indexes))
}

impl VaultInner {
    fn restore_head_anchor_pages(&self, path: &std::path::Path) -> Result<()> {
        use crate::core::storage::anchor_archive;

        let read = self.db.read()?;
        let Some(head) = anchor_archive::head(&read)? else {
            return Ok(());
        };
        drop(read);
        self.restore_anchor_manifest_pages(path, &head.proof.candidate)?;
        Ok(())
    }

    fn restore_anchor_manifest_pages(
        &self,
        path: &std::path::Path,
        candidate: &crate::core::index::finality::AnchorCandidate,
    ) -> Result<bool> {
        use crate::core::index::checkpoint::{ContributionKind, ShardLimits, open_shard};
        use crate::core::index::checkpoint_catalogue::{CatalogueLimits, CatalogueWalker};
        use crate::core::index::checkpoint_manifest::{
            ManifestLimits, open_manifest, verify_manifest_signature,
        };
        use crate::core::storage::{anchor_locks, manifest_pages};

        let anchor = candidate.hash()?;
        let read = self.db.read()?;
        if manifest_pages::anchor_pages_complete(&read, &anchor)? {
            return Ok(false);
        }
        let fetch = |name: ObjectName| {
            if anchor_locks::is_released(&read, &name)? {
                return Ok(None);
            }
            checkpoint_publication::bootstrap::read(path, name)
        };
        let Some(manifest_bytes) = (if anchor_locks::is_released(&read, &candidate.checkpoint)? {
            None
        } else {
            checkpoint_publication::bootstrap::read_manifest(self, path, candidate.checkpoint)?
        }) else {
            return Ok(false);
        };
        let header = verify_manifest_signature(&manifest_bytes, ManifestLimits::default())?;
        let Some(manifest_key) = self.index_keys.get(&header.key_epoch) else {
            return Ok(false);
        };
        let opened = open_manifest(&manifest_bytes, manifest_key, ManifestLimits::default())?;
        let keys_map = &self.index_keys;
        let write = self.db.write()?;
        let restored = (|| -> Result<()> {
            let mut walker = CatalogueWalker::new(
                self.vault_id,
                opened.manifest.catalog_root,
                CatalogueLimits::default(),
            )?;
            while let Some(shard) = walker.next(&mut |name| fetch(*name), keys_map)? {
                if shard.kind() != ContributionKind::ManifestPages {
                    continue;
                }
                let shard_bytes = fetch(shard.name())?
                    .ok_or_else(|| Error::not_found("ManifestPages shard is unavailable"))?;
                let (_, contributions) = open_shard(
                    self.vault_id,
                    ContributionKind::ManifestPages,
                    keys_map,
                    &shard_bytes,
                    ShardLimits::default(),
                )?;
                for contribution in contributions {
                    let page = contribution.page()?;
                    manifest_pages::restore_anchor_page(&write, &anchor, &page)?;
                }
            }
            Ok(())
        })();
        match restored {
            Err(Error::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
            Ok(()) => {
                manifest_pages::finish_anchor_pages(&write, &anchor)?;
                write.commit()?;
                Ok(true)
            }
        }
    }

    fn retained_manifest_tree_names(
        &self,
        path: &std::path::Path,
        candidate: &crate::core::index::finality::AnchorCandidate,
        partial: bool,
    ) -> Result<Vec<crate::core::index::ObjectName>> {
        use crate::core::index::checkpoint::ContributionKind;
        use crate::core::index::checkpoint_catalogue::{CatalogueLimits, CatalogueWalker};
        use crate::core::index::checkpoint_manifest::{
            ManifestLimits, open_manifest, verify_manifest_signature,
        };
        use crate::core::storage::anchor_locks;

        let tx = self.db.read()?;
        let reject_released = |name| {
            if anchor_locks::is_released(&tx, &name)? {
                return Err(Error::not_found("Retained manifest object was released"));
            }
            Ok(())
        };
        let fetch = |name: ObjectName| {
            reject_released(name)?;
            checkpoint_publication::bootstrap::read(path, name)
        };
        reject_released(candidate.checkpoint)?;
        let manifest_bytes =
            checkpoint_publication::bootstrap::read_manifest(self, path, candidate.checkpoint)?
                .ok_or_else(|| Error::not_found("Checkpoint manifest is unavailable"))?;
        let header = verify_manifest_signature(&manifest_bytes, ManifestLimits::default())?;
        let manifest_key = self
            .index_keys
            .get(&header.key_epoch)
            .ok_or_else(|| Error::not_found("Checkpoint manifest index key is unavailable"))?;
        let opened = open_manifest(&manifest_bytes, manifest_key, ManifestLimits::default())?;
        let mut names = Vec::new();
        let mut walker = CatalogueWalker::new(
            self.vault_id,
            opened.manifest.catalog_root,
            CatalogueLimits::default(),
        )?;
        loop {
            match walker.next(&mut |name| fetch(*name), &self.index_keys) {
                Ok(Some(shard)) => {
                    if shard.kind() == ContributionKind::ManifestPages {
                        reject_released(shard.name())?;
                        names.push(shard.name());
                    }
                }
                Ok(None) => break,
                Err(Error::NotFound(_)) if partial => break,
                Err(error) => return Err(error),
            }
        }
        Ok(names)
    }

    fn decode_index_segment(&self, bytes: &[u8], index_key: &[u8; 32]) -> Result<Segment> {
        self.decode_index_segment_with_scope(bytes, index_key, None)
    }

    fn decode_incoming_index_segment(
        &self,
        bytes: &[u8],
        index_key: &[u8; 32],
        path: &std::path::Path,
    ) -> Result<Segment> {
        self.decode_index_segment_with_scope(bytes, index_key, Some(path))
    }

    fn decode_index_segment_with_scope(
        &self,
        bytes: &[u8],
        index_key: &[u8; 32],
        incoming: Option<&std::path::Path>,
    ) -> Result<Segment> {
        use crate::core::index::manifest::PageSource;
        use crate::core::storage::{anchor_archive, manifest_pages};

        let identity = self.db.object_identity_key();
        let published = manifest_pages::PublishedPages(&self.db);
        let live_cut = std::cell::OnceCell::new();
        let historical_anchor = std::cell::Cell::new(false);
        let historical_tree_available = std::cell::Cell::new(None);
        let missing_base = std::cell::Cell::new(None);
        let decode = |offered: Option<&dyn PageSource>| {
            segment::decode_index_segment_with_lookup(
                bytes,
                index_key,
                identity,
                |digest, signed| {
                    let base = signed.base;
                    if let Some(offered) = offered
                        && let Some(page) = offered.page(digest)?
                    {
                        return Ok(Some(page));
                    }
                    if incoming.is_none() {
                        return published.page(digest);
                    }
                    let crate::core::index::SourceBase::Anchor(anchor) = base else {
                        return Ok(None);
                    };
                    let tx = self.db.read()?;
                    if live_cut.get().is_none() {
                        let head = anchor_archive::head(&tx)?;
                        let head_identity = head
                            .as_ref()
                            .map(|row| row.proof.candidate.hash())
                            .transpose()?;
                        if anchor != self.trust_anchor.genesis_hash && head_identity != Some(anchor)
                        {
                            match anchor_archive::frontier_for_anchor(&tx, anchor) {
                                Ok(_) => {}
                                Err(Error::Corrupted(reason))
                                    if reason == "Anchor predecessor is outside the chain" =>
                                {
                                    return Ok(None);
                                }
                                Err(error) => return Err(error),
                            }
                            historical_anchor.set(true);
                        }
                        // Even a source sealed against an older base may reach a
                        // device after a newer cut allowed its original pages to
                        // be removed. A hot device follows the same rule.
                        let cut = head
                            .map(|head| head.proof.candidate.frontier)
                            .unwrap_or_default();
                        let _ = live_cut.set(cut);
                    }
                    let cut = live_cut.get().map(Vec::as_slice).unwrap_or_default();
                    let frontier = match anchor_archive::cut_for_anchor(&tx, anchor) {
                        Ok(base) => signed.complete(&base)?,
                        Err(Error::Corrupted(reason))
                            if reason == "Anchor predecessor is outside the chain" =>
                        {
                            return Ok(None);
                        }
                        Err(error) => return Err(error),
                    };
                    if manifest_pages::causal_source(&tx, digest, &frontier, cut, |device, seq| {
                        self.membership.can_write_at(&device, seq)
                    })? {
                        return manifest_pages::get(&tx, digest);
                    }
                    if manifest_pages::has_anchor_page(&tx, &anchor, digest)? {
                        let available = if historical_anchor.get() {
                            if let Some(available) = historical_tree_available.get() {
                                available
                            } else {
                                let candidate =
                                    anchor_archive::candidate_for_identity(&tx, anchor)?;
                                let path = incoming.ok_or(Error::Aborted)?;
                                let available = match self
                                    .retained_manifest_tree_names(path, &candidate, false)
                                {
                                    Ok(_) => true,
                                    Err(Error::NotFound(_)) => false,
                                    Err(error) => return Err(error),
                                };
                                historical_tree_available.set(Some(available));
                                available
                            }
                        } else {
                            true
                        };
                        if available {
                            return manifest_pages::get(&tx, digest);
                        }
                    }
                    if anchor != self.trust_anchor.genesis_hash
                        && !manifest_pages::anchor_pages_complete(&tx, &anchor)?
                    {
                        missing_base.set(Some(anchor));
                    }
                    Ok(None)
                },
            )
        };
        let reason = match decode(None) {
            Err(Error::NotFound(reason)) => reason,
            other => return other,
        };
        if let (Some(path), Some(anchor)) = (incoming, missing_base.get()) {
            // Only an admitted base can reach the lookup's missing-page path.
            let candidate = anchor_archive::candidate_for_identity(&self.db.read()?, anchor)?;
            if self.restore_anchor_manifest_pages(path, &candidate)? {
                match decode(None) {
                    Err(Error::NotFound(_)) => {}
                    result => return result,
                }
            }
        }
        // Earlier parts of the same atomic commit may carry the page.
        let earlier = if let Some(batch) = segment::batch_pages(bytes, index_key)?
            .0
            .filter(|batch| batch.part > 1)
        {
            let header = segment::peek_header(bytes)?;
            let tx = self.db.read()?;
            segment::earlier_batch_pages(
                batch,
                &header.device,
                header.seq,
                |seq| {
                    tx.get_plain::<Vec<u8>>(
                        Table::Segments,
                        &crate::core::storage::metadata_store::segment_key(&header.device, seq),
                    )
                },
                |epoch| {
                    Ok(*self
                        .index_keys
                        .get(epoch)
                        .ok_or_else(|| Error::Locked("Unknown batch epoch".into()))?
                        .snapshot())
                },
            )?
        } else {
            crate::core::index::manifest::PageMap::default()
        };
        // A later source on the same author's chain can re-send the page.
        let later = sync::offered_later_pages(bytes)?;
        if earlier.0.is_empty() && later.is_none() {
            return Err(Error::NotFound(reason));
        }
        let later = later.unwrap_or_default();
        decode(Some(&crate::core::index::manifest::Layered(
            &earlier,
            &sync::RecordingPages(&later),
        )))
    }

    /// Put before each multi-unit version the manifest pages no live segment
    /// carries. A page a segment this device queued or accepted carries, and
    /// that no admitted compaction has covered since, precedes the version in
    /// author order, so a rename or a second copy publishes no page. A page
    /// kept only for a locally retained version, one a compaction may have
    /// removed, or one cleared during a long upload, goes in again; carrying
    /// a page twice changes nothing.
    fn add_manifest_pages(&self, records: Vec<IndexRecord>) -> Result<Vec<IndexRecord>> {
        if !records.iter().any(|record| {
            matches!(record, IndexRecord::Version(version)
                if version.content().is_some_and(|body| body.units.len() > 1))
        }) {
            return Ok(records);
        }
        let tx = self.db.read()?;
        let mut added = std::collections::HashSet::new();
        let mut output = Vec::with_capacity(records.len());
        for record in records {
            if let IndexRecord::Manifest(page) = &record {
                added.insert(page.digest()?);
            }
            if let IndexRecord::Version(version) = &record
                && let Some(body) = version.content()
            {
                for (digest, page) in
                    crate::core::index::manifest::Manifest::build(&body.units)?.pages
                {
                    if !crate::core::storage::manifest_pages::still_carried(&tx, &digest)?
                        && added.insert(digest)
                    {
                        output.push(IndexRecord::Manifest(page));
                    }
                }
            }
            output.push(record);
        }
        Ok(output)
    }

    /// Send again, in a new segment, every page that this device's own
    /// versions after its position `after` in an admitted cut name and that
    /// no live segment carries any more. Such a version was committed before
    /// this device admitted the anchor that may remove the page's carriers.
    /// A page this device re-sends may resolve its earlier version for a
    /// reader that lacks the page; sending a page again changes nothing.
    pub(super) fn recarry_own_pages_after(&mut self, after: u64) -> Result<()> {
        let mut pages = Vec::new();
        {
            let tx = self.db.read()?;
            let head = crate::core::storage::anchor_archive::head(&tx)?
                .map(|head| head.proof.candidate.hash())
                .transpose()?;
            let mut seen = std::collections::HashSet::new();
            // Pages an own segment after the cut carries; a reader of any
            // own version after the cut may use them.
            let mut carried_after_cut = std::collections::HashSet::new();
            // A version sealed against an older base cannot use the pages
            // the new anchor keeps: it resolves only through its own base or
            // a carrier after the cut, so those pages travel again too.
            let mut collect = |body: &ContentBody,
                               older_base: bool,
                               carried_after_cut: &std::collections::HashSet<[u8; 32]>|
             -> Result<()> {
                if body.units.len() < 2 {
                    return Ok(());
                }
                for (digest, page) in
                    crate::core::index::manifest::Manifest::build(&body.units)?.pages
                {
                    let due = if older_base {
                        !carried_after_cut.contains(&digest)
                    } else {
                        !crate::core::storage::manifest_pages::still_carried(&tx, &digest)?
                    };
                    if due && seen.insert(digest) {
                        pages.push(IndexRecord::Manifest(page));
                    }
                }
                Ok(())
            };
            if let Some(own) = tx.frontier(&self.device_id)? {
                for seq in after.saturating_add(1)..=own.applied_seq {
                    let Some(stored) = tx.get_plain::<Vec<u8>>(
                        Table::Segments,
                        &crate::core::storage::metadata_store::segment_key(&self.device_id, seq),
                    )?
                    else {
                        continue;
                    };
                    let header = segment::peek_header(&stored)?;
                    let Some(key) = self.index_keys.get(&header.epoch) else {
                        continue;
                    };
                    let decoded = self.decode_index_segment(&stored, &key.snapshot())?;
                    let older_base = head.is_some_and(|head| {
                        decoded.causality.base != crate::core::index::SourceBase::Anchor(head)
                    });
                    for record in &decoded.records {
                        match record {
                            IndexRecord::Manifest(page) => {
                                carried_after_cut.insert(page.digest()?);
                            }
                            IndexRecord::Version(version) => {
                                if let Some(body) = version.content() {
                                    collect(body, older_base, &carried_after_cut)?;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            // Pending records seal against the admitted head.
            for record in crate::core::storage::pending::load(&tx, self.device_id)?.records {
                if let IndexRecord::Version(version) = &record
                    && let Some(body) = version.content()
                {
                    collect(body, false, &carried_after_cut)?;
                }
            }
        }
        if pages.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        if RESEND_FAULT.with(|fault| fault.get()) == Some(ResendFault::BeforeSend) {
            return Err(Error::Io(std::io::Error::other(
                "injected manifest re-send failure",
            )));
        }
        SENDING_DUE_PAGES.with(|sending| sending.set(true));
        let sent = self.commit_with_time(pages, None);
        SENDING_DUE_PAGES.with(|sending| sending.set(false));
        sent.map(drop)
    }

    /// Whether an admitted anchor closed this device's chain at the position
    /// its current dormancy names. A declaration after a return stays without
    /// effect until a cut ends at it, so the returned device keeps voting.
    pub(super) fn own_closed_dormant(&self, tx: &impl TxRead) -> Result<bool> {
        Ok(
            crate::core::storage::anchor_archive::closed_position(tx, self.device_id)?
                .is_some_and(|closed| self.membership.dormant_at(&self.device_id, closed.seq)),
        )
    }

    /// Send the pages an admitted compaction left due before any other own
    /// record. A failure stops this device's writes until the pages are
    /// sent; a crash leaves the mark, so the next write sends them first.
    pub(super) fn send_due_pages(&mut self) -> Result<()> {
        if SENDING_DUE_PAGES.with(std::cell::Cell::get)
            || !crate::core::storage::manifest_pages::resend_due(&self.db.read()?)?
        {
            return Ok(());
        }
        // An anchor that closes this device's chain as dormant abandons its
        // own records after the closure. Its return replays them as new
        // versions that carry their pages, so nothing is due here.
        let closed_dormant = self.own_closed_dormant(&self.db.read()?)?;
        if !closed_dormant && self.membership.can_write_at(&self.device_id, u64::MAX) {
            let after = crate::core::storage::anchor_archive::head(&self.db.read()?)?
                .and_then(|head| {
                    head.proof
                        .candidate
                        .frontier
                        .iter()
                        .find(|position| position.device == self.device_id)
                        .map(|position| position.seq)
                })
                .unwrap_or(0);
            self.recarry_own_pages_after(after)?;
            #[cfg(test)]
            if RESEND_FAULT.with(|fault| fault.get()) == Some(ResendFault::AfterSend) {
                return Err(Error::Io(std::io::Error::other(
                    "injected crash after a manifest re-send",
                )));
            }
        }
        // A crash before this point sends again only what no queued or
        // accepted segment carries yet.
        let tx = self.db.write()?;
        crate::core::storage::manifest_pages::clear_resend_due(&tx)?;
        tx.commit()
    }

    fn install_epoch_key(&mut self, epoch: KeyEpoch, key: &[u8; 32]) -> Result<()> {
        let index_key = segment::index_key(key);
        if self
            .epoch_keys
            .get(&epoch)
            .is_some_and(|retained| **retained == *key)
            && self
                .index_keys
                .get(&epoch)
                .is_some_and(|retained| **retained == *index_key)
        {
            return self.refresh_unit_verifier();
        }
        let (epoch_key_secret, index_key_secret) =
            self.epoch_key_pool.insert_pair(key, &index_key)?;
        if epoch == self.genesis_key_epoch {
            self.db.initialize_object_identity(key)?;
        }
        // Refresh can require additional locked memory for the verifier roots.
        // Keep the old handles until the new verifier is installed.
        let previous_epoch = self.epoch_keys.insert(epoch, epoch_key_secret);
        let previous_index = self.index_keys.insert(epoch, index_key_secret);
        if let Err(error) = self.refresh_unit_verifier() {
            self.epoch_keys.remove(&epoch);
            self.index_keys.remove(&epoch);
            self.epoch_keys
                .extend(previous_epoch.map(|key| (epoch, key)));
            self.index_keys
                .extend(previous_index.map(|key| (epoch, key)));
            return Err(error);
        }
        Ok(())
    }

    /// Let the local store check fetched units with every epoch key now held.
    /// A copy that states another subtree is checked under that subtree's
    /// keys, derived from the same roots.
    pub(in crate::core) fn refresh_unit_verifier(&self) -> Result<()> {
        if !self.epoch_keys.contains_key(&self.genesis_key_epoch) {
            return Ok(());
        }
        self.cas
            .set_unit_verifier(Arc::new(self.subtree_unit_keys(SubtreeId::ROOT)?))
    }

    fn revoke_content_keys(&self) {
        let keys = std::mem::take(
            &mut *self
                .content_keys
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for key in keys.into_iter().filter_map(|key| key.upgrade()) {
            key.revoke();
        }
    }
    fn device(&self) -> Result<&DeviceKey> {
        self.device
            .as_ref()
            .ok_or_else(|| Error::Locked("Vault is locked".into()))
    }

    fn check(&self) -> Result<()> {
        if self.unlocked {
            Ok(())
        } else if self.sealed {
            Err(Error::Sealed)
        } else {
            Err(Error::Locked("Vault is locked".into()))
        }
    }

    /// Unit keys of a body's subtree.
    fn unit_keys(&self, body: &ContentBody) -> Result<UnitKeys> {
        self.subtree_unit_keys(body.subtree)
    }

    /// Unit keys of one subtree: every epoch key this device holds, the
    /// current epoch first.
    pub(in crate::core) fn subtree_unit_keys(&self, subtree: SubtreeId) -> Result<UnitKeys> {
        let master = self
            .epoch_keys
            .get(&self.genesis_key_epoch)
            .ok_or_else(|| Error::Corrupted("Master key is missing".into()))?;
        let roots = Arc::new(UnitRoots {
            identity: crate::core::crypto::memory::RevocableKey::new(
                &crate::core::index::UnitIdentityKey::from_master(master)?.root_bytes(),
            )?,
            local: crate::core::crypto::memory::RevocableKey::new(&*self.local_key)?,
        });
        let (names, local_names) = subtree_names(&roots, subtree)?;
        let mut epochs = Vec::with_capacity(self.epoch_keys.len());
        if let Some(key) = self.epoch_keys.get(&self.current_epoch) {
            epochs.push((
                self.current_epoch,
                crate::core::crypto::memory::RevocableKey::from_pooled(key),
            ));
        }
        for (epoch, key) in &self.epoch_keys {
            if *epoch != self.current_epoch {
                epochs.push((
                    *epoch,
                    crate::core::crypto::memory::RevocableKey::from_pooled(key),
                ));
            }
        }
        let mut registry = self
            .content_keys
            .lock()
            .map_err(|_| Error::Locked("Content key registry unavailable".into()))?;
        registry.retain(|key| key.strong_count() != 0);
        registry.push(Arc::downgrade(&names));
        registry.push(Arc::downgrade(&local_names));
        registry.push(Arc::downgrade(&roots.identity));
        registry.push(Arc::downgrade(&roots.local));
        registry.extend(epochs.iter().map(|(_, key)| Arc::downgrade(key)));
        Ok(UnitKeys {
            vault: self.vault_id,
            subtree,
            names,
            local_names,
            roots,
            local: false,
            epochs,
            frames: std::sync::Mutex::new(None),
        })
    }

    fn new_body(&self, mtime_ns: i64, executable: bool) -> ContentBody {
        ContentBody {
            size: 0,
            mtime_ns,
            executable,
            is_symlink: false,
            subtree: SubtreeId::ROOT,
            units: Vec::new(),
            content_type: crate::core::attributes::OCTET_STREAM.to_owned(),
            attributes: Vec::new(),
        }
    }

    /// Seal records into this device's log and apply them atomically.
    fn commit(&mut self, records: Vec<IndexRecord>) -> Result<apply::AcceptEffects> {
        let scheduled = self.write_options.publisher.publish_window_ms != 0
            && !records.is_empty()
            && records
                .iter()
                .all(|record| matches!(record, IndexRecord::Version(_)));
        let mut bodies = records.iter().filter_map(|record| match record {
            IndexRecord::Version(version) => match &version.body {
                VersionBody::Content(body) => Some((version.file, body)),
                _ => None,
            },
            _ => None,
        });
        if let Some((file, body)) = bodies.next()
            && bodies.next().is_none()
            && let Some(packs) = self.stage_private_references(file, &body.units)?
        {
            return packs.commit_references(self, records, scheduled);
        }
        if scheduled {
            self.queue_scheduled_with_publication(records, self.current_epoch, &[], || {})
        } else {
            self.commit_with_time(records, None)
        }
    }

    /// Preserve a preselected publication time for records that authenticate it.
    fn commit_with_time(
        &mut self,
        records: Vec<IndexRecord>,
        publication_time_ms: Option<u64>,
    ) -> Result<apply::AcceptEffects> {
        self.commit_at_epoch(records, publication_time_ms, self.current_epoch)
    }

    /// Management repairs may use a recipient's historical epoch for bootstrap.
    fn commit_at_epoch(
        &mut self,
        records: Vec<IndexRecord>,
        publication_time_ms: Option<u64>,
        epoch: KeyEpoch,
    ) -> Result<apply::AcceptEffects> {
        self.commit_at_epoch_with_publication(records, publication_time_ms, epoch, &[], || {})
    }

    /// Mark durable content ownership before fallible post-publication upkeep.
    fn commit_at_epoch_with_publication(
        &mut self,
        records: Vec<IndexRecord>,
        publication_time_ms: Option<u64>,
        epoch: KeyEpoch,
        staged_hashes: &[[u8; 32]],
        published: impl FnOnce(),
    ) -> Result<apply::AcceptEffects> {
        self.commit_with_preparation(
            records,
            publication_time_ms,
            epoch,
            staged_hashes,
            published,
            CommitPreparation::None,
        )
    }
    fn commit_retirement_maintenance(&mut self, now_epoch_ms: u64) -> Result<apply::AcceptEffects> {
        self.commit_with_preparation(
            Vec::new(),
            Some(now_epoch_ms),
            self.current_epoch,
            &[],
            || {},
            CommitPreparation::Retirement(None),
        )
    }
    fn commit_checkpoint_retirement_maintenance(
        &mut self,
        now_epoch_ms: u64,
        acknowledge: &mut dyn FnMut(&WriteTx<'_>) -> Result<()>,
    ) -> Result<apply::AcceptEffects> {
        self.commit_with_preparation(
            Vec::new(),
            Some(now_epoch_ms),
            self.current_epoch,
            &[],
            || {},
            CommitPreparation::Retirement(Some(acknowledge)),
        )
    }

    /// Refuse a commit that mixes ordinary, authority, and proof record classes,
    /// or puts a proof record in a multi-segment batch (`FORMAT.md §6.1`).
    fn check_proof_commit(
        &self,
        records: &[IndexRecord],
        publication_time_ms: Option<u64>,
    ) -> Result<()> {
        use crate::core::index::checkpoint_inputs::is_proof_record;
        if records.is_empty() {
            return Ok(());
        }
        let has_proof = records.iter().any(is_proof_record);
        let has_authority = records
            .iter()
            .any(crate::core::index::membership::is_membership_input);
        let has_ordinary = records.iter().any(|r| {
            !is_proof_record(r) && !crate::core::index::membership::is_membership_input(r)
        });
        if usize::from(has_proof) + usize::from(has_authority) + usize::from(has_ordinary) > 1 {
            return Err(Error::InvalidConfig(
                "A commit must not mix ordinary, authority, and proof records".into(),
            ));
        }
        if !has_proof {
            return Ok(());
        }
        let commit = crate::core::index::RecordCommit {
            commit_time_ms: publication_time_ms.unwrap_or_else(|| self.clock.now_ms()),
        };
        let mut payload_bytes = 0u64;
        for record in records {
            let body = crate::core::index::encode_record_body(record, self.device_id)?;
            payload_bytes += crate::core::storage::pending::wire_length(&body, commit);
        }
        if records.len() > 1
            && (records.len() > MAX_RECORDS_PER_SEGMENT
                || payload_bytes
                    > MAX_SEGMENT_PAYLOAD_BYTES
                        .min(self.write_options.publisher.segment_target_bytes))
        {
            return Err(Error::InvalidConfig(
                "Proof records of one commit must fit in one segment".into(),
            ));
        }
        Ok(())
    }

    fn commit_with_preparation(
        &mut self,
        records: Vec<IndexRecord>,
        publication_time_ms: Option<u64>,
        epoch: KeyEpoch,
        staged_hashes: &[[u8; 32]],
        published: impl FnOnce(),
        mut preparation: CommitPreparation<'_>,
    ) -> Result<apply::AcceptEffects> {
        self.check_proof_commit(&records, publication_time_ms)?;
        if !records.is_empty() {
            self.send_due_pages()?;
        }
        if records.iter().any(IndexRecord::requires_write)
            && !self.membership.can_write_at(&self.device_id, u64::MAX)
        {
            return Err(Error::InvalidConfig(
                "Device cannot publish file or storage changes".into(),
            ));
        }
        let records = self.add_manifest_pages(records)?;
        let ordinary = records.iter().all(|record| {
            matches!(
                record,
                IndexRecord::Version(_)
                    | IndexRecord::Manifest(_)
                    | IndexRecord::PackLocator(_)
                    | IndexRecord::SyncPosition(_)
            )
        });
        if publication_time_ms.is_none()
            && records.len() <= crate::core::storage::pending::MAX_RECORD_COUNT
            && ordinary
            && matches!(
                preparation,
                CommitPreparation::None | CommitPreparation::AtomicLocal(_)
            )
        {
            if records.is_empty() {
                if let CommitPreparation::AtomicLocal(finish) = &mut preparation {
                    let tx = self.db.write()?;
                    finish(&tx)?;
                    tx.commit()?;
                }
                published();
                return Ok(apply::AcceptEffects::default());
            }
            let effects = self.queue_with_preparation(
                records,
                epoch,
                staged_hashes,
                published,
                preparation,
                self.write_options.publisher.publish_window_ms == 0,
            )?;
            if self.write_options.publisher.publish_window_ms != 0 {
                self.publisher_signal.request();
            }
            return Ok(effects);
        }
        write_options::validate_content_records(
            &records,
            self.device_id,
            self.write_options.content_max_units,
        )?;
        if records.is_empty() && matches!(preparation, CommitPreparation::None) {
            return Ok(apply::AcceptEffects::default());
        }
        self.validate_version_identities(&records)?;
        self.refuse_fenced_reliance(&records)?;
        let retirement_maintenance = matches!(&preparation, CommitPreparation::Retirement(_));
        for record in &records {
            if let IndexRecord::MemberDormant(value) = record {
                sync::validate_dormancy_declaration(&self.db.read()?, value, self.device_id)?;
            }
        }
        let publication_tx = self.db.write()?;
        let sealed_pending = self.seal_pending_transaction(&publication_tx)?;
        let tx = &publication_tx;
        if let CommitPreparation::Policy(plan) = &preparation {
            plan.apply(tx)?;
        }
        if retirement_maintenance {
            crate::core::storage::retirement_work::process_due(
                tx,
                self.device_id,
                publication_time_ms.unwrap_or_else(|| self.clock.now_ms()),
            )?;
        }
        if (!retirement_maintenance || !records.is_empty())
            && !self.membership.is_authorized(&self.device_id, u64::MAX)
            && self.trust_anchor.genesis_hash != [0; 32]
        {
            return Err(Error::InvalidConfig("This device is revoked".into()));
        }
        let authority_changed = records
            .iter()
            .any(crate::core::index::membership::is_authority);
        let fresh_enrollment = if let [IndexRecord::Member(member)] = records.as_slice() {
            if !self.membership.is_member(&member.device)
                && member.added_by == self.device_id
                && member.device != self.device_id
                && member.recovery_proof.is_empty()
            {
                Some(member.device)
            } else {
                None
            }
        } else {
            None
        };
        if records.is_empty() {
            match &mut preparation {
                CommitPreparation::Retirement(Some(finish))
                | CommitPreparation::AtomicLocal(finish) => finish(tx)?,
                _ => (),
            }
            #[cfg(test)]
            if sealed_pending != 0 {
                pending::crash_checkpoint("before_seal_commit");
            }
            publication_tx.commit()?;
            if sealed_pending != 0 {
                crate::core::work_metrics::record_segment_seal(
                    false,
                    crate::core::work_metrics::SegmentSealReason::Wait,
                );
            }
            #[cfg(test)]
            if sealed_pending != 0 {
                pending::crash_checkpoint("after_seal_commit");
            }
            if sealed_pending != 0 {
                self.pending_observation = None;
            }
            return Ok(apply::AcceptEffects::default());
        }
        let commit_time_ms = publication_time_ms.unwrap_or_else(|| self.clock.now_ms());
        let commit = crate::core::index::RecordCommit { commit_time_ms };
        // Authority replay binds revocations to an epoch opening in the same
        // original. The publisher target is soft for these mutations.
        let same_original = matches!(
            records.as_slice(),
            [IndexRecord::Revoke { .. }, IndexRecord::EpochKeys { .. }]
        );
        let mut parts: Vec<
            Vec<(
                IndexRecord,
                crate::core::wire::HashedBytes,
                crate::core::index::RecordCommit,
            )>,
        > = vec![Vec::new()];
        let mut part_bytes = 0u64;
        for record in records {
            let mut body = crate::core::index::encode_record_body(&record, self.device_id)?;
            match &record {
                IndexRecord::VaultPolicy(_)
                    if !self.membership.vault_policy_unknown_fields.is_empty() =>
                {
                    body = crate::core::wire::records::append_policy_unknown_fields(
                        &body,
                        &self.membership.vault_policy_unknown_fields,
                    )?;
                }
                IndexRecord::RetentionPolicy(_)
                    if !self.membership.retention_policy_unknown_fields.is_empty() =>
                {
                    body = crate::core::wire::records::append_policy_unknown_fields(
                        &body,
                        &self.membership.retention_policy_unknown_fields,
                    )?;
                }
                _ => {}
            }
            let record_commit = commit;
            let last = parts.len() - 1;
            let size = crate::core::storage::pending::wire_length(&body, record_commit);
            if !same_original
                && !parts[last].is_empty()
                && (parts[last].len() >= MAX_RECORDS_PER_SEGMENT
                    || part_bytes + size
                        > MAX_SEGMENT_PAYLOAD_BYTES
                            .min(self.write_options.publisher.segment_target_bytes))
            {
                parts.push(Vec::new());
                part_bytes = 0;
            }
            part_bytes += size;
            let last = parts.len() - 1;
            parts[last].push((record, body, record_commit));
        }
        let of = u32::try_from(parts.len())
            .map_err(|_| Error::Unsupported("Mutation exceeds the batch limit".into()))?;
        let index_key = self
            .index_keys
            .get(&epoch)
            .ok_or_else(|| Error::Locked("Vault is locked".into()))?
            .snapshot();
        let device_seed = Zeroizing::new(*self.device()?.seed_bytes());
        let device = DeviceKey::from_seed(&device_seed)?;
        // A new admission must not activate a retained or held author prefix.
        // Native source probes are bounded and do not trust mutable hint counts.
        let fresh_enrollment = fresh_enrollment
            .map(|device| -> Result<_> {
                let mut upper = device.0.to_vec();
                while upper.last() == Some(&255) {
                    upper.pop();
                }
                if let Some(last) = upper.last_mut() {
                    *last += 1;
                }
                let upper = (!upper.is_empty()).then_some(upper);
                for table in [
                    Table::AuthorIndex,
                    Table::Segments,
                    Table::BootstrapSources,
                    Table::SegmentHashes,
                ] {
                    if !tx
                        .range_raw(table, &device.0, upper.as_deref(), 1)?
                        .is_empty()
                    {
                        return Ok(None);
                    }
                }
                Ok(Some((self.membership.clone(), device)))
            })
            .transpose()?
            .flatten();
        let own = tx.frontier(&self.device_id)?;
        let mut seq = own.map_or(0, |entry| entry.seq);
        let first_unpublished_seq = seq
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Own sequence overflow".into()))?;
        let mut prev = own.map(|entry| entry.hash);
        let mut time_ms = commit_time_ms.max(self.clock.now_ms());
        if seq > 0 {
            if let Some(meta) = tx.segment_meta(&self.device_id, seq)? {
                time_ms = time_ms.max(meta.time_ms);
            }
        }
        let mut membership = self.membership.clone();
        let mut effects = apply::AcceptEffects::default();
        let parts_len = parts.len();
        let mut earlier_parts: Vec<Segment> = Vec::new();
        for (index, records) in parts.into_iter().enumerate() {
            seq = seq
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Own sequence overflow".into()))?;
            let (records, record_commits): (Vec<_>, Vec<_>) = records
                .into_iter()
                .map(|(record, body, commit)| ((record, body), commit))
                .unzip();
            let (records, record_bodies): (Vec<_>, Vec<_>) = records.into_iter().unzip();
            let active_return = matches!(records.as_slice(), [IndexRecord::MemberActive]);
            if active_return {
                let closed =
                    crate::core::storage::anchor_archive::closed_position(tx, self.device_id)?
                        .ok_or_else(|| Error::Locked("Return has no admitted closure".into()))?;
                self.check_publication_format()?;
                let marker = tx
                    .get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                        Table::ReturnJournal,
                        &[],
                    )?
                    .ok_or_else(|| Error::Locked("Return journal is missing".into()))?;
                let _head = crate::core::storage::anchor_archive::head(tx)?
                    .ok_or_else(|| Error::Locked("Return anchor is missing".into()))?;
                let differs = if marker.phase != 2 {
                    Some(format!("journal phase {}", marker.phase))
                } else if closed.seq.checked_add(1) != Some(seq) {
                    Some(format!("sequence {seq} after closure {}", closed.seq))
                } else if prev != Some(closed.hash) {
                    Some("predecessor is not the closed segment".to_owned())
                } else if self
                    .format_blocks
                    .get(&self.device_id)
                    .is_some_and(|block| seq >= block.blocked_seq)
                {
                    Some("format block".to_owned())
                } else {
                    None
                };
                if let Some(differs) = differs {
                    return Err(Error::Locked(format!(
                        "Return segment context differs: {differs}"
                    )));
                }
            } else {
                self.check_format_block(&self.device_id, seq)?;
            }
            let mut segment = Segment {
                causality: Default::default(),
                format: membership.write_format()?,
                vault_id: self.vault_id,
                device: self.device_id,
                seq,
                prev,
                epoch,
                time_ms,
                batch: (of > 1).then_some(BatchPart {
                    part: index as u32 + 1,
                    of,
                }),
                records,
                record_commits,
                record_bodies,
            };
            crate::core::storage::source_clocks::prepare(tx, &mut segment)?;
            let bytes = encode_local_segment(&segment, &index_key, &device)?;
            let hash = segment::segment_hash(&bytes);
            if self.trust_anchor.genesis_hash == [0; 32] && segment.seq == 1 {
                let mut anchor = self.trust_anchor;
                anchor.genesis_hash = hash;
                tx.put_identity(&Identity {
                    vault_id: self.vault_id,
                    trust_anchor: anchor,
                    device_seed: *device.seed_bytes(),
                    device_name: self.device_name.clone(),
                    genesis_key_epoch: self.genesis_key_epoch,
                })?;
            }
            let part_effects = apply::accept_with_parts(
                tx,
                &bytes,
                &segment,
                hash,
                &self.index_keys,
                &mut membership,
                (of > 1 && index + 1 == parts_len).then_some(earlier_parts.as_slice()),
            )?;
            if active_return {
                let mut marker = tx
                    .get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                        Table::ReturnJournal,
                        &[],
                    )?
                    .ok_or_else(|| Error::Corrupted("Return phase is missing".into()))?;
                marker.phase = 3;
                tx.put_sealed(Table::ReturnJournal, &[], &marker)?;
            }
            effects.changed_files.extend(part_effects.changed_files);
            effects.identity_replay_required |= part_effects.identity_replay_required;
            effects.members_changed |= part_effects.members_changed;
            effects.authority_changed |= part_effects.authority_changed;
            effects
                .retirement_targets
                .extend(part_effects.retirement_targets);
            tx.put_plain(Table::Unpublished, &seq.to_be_bytes(), &())?;
            crate::core::storage::unpublished::record_segment(tx, self.device_id, &segment)?;
            if self.trust_anchor.genesis_hash == [0; 32] && segment.seq == 1 {
                self.trust_anchor.genesis_hash = hash;
                tx.put_identity(&Identity {
                    vault_id: self.vault_id,
                    trust_anchor: self.trust_anchor,
                    device_seed: *device.seed_bytes(),
                    device_name: self.device_name.clone(),
                    genesis_key_epoch: self.genesis_key_epoch,
                })?;
            }
            prev = Some(hash);
            if of > 1 && index + 1 < parts_len {
                earlier_parts.push(segment);
            }
        }
        if effects.identity_replay_required {
            effects
                .changed_files
                .extend(self.replay_identity_projection(tx, &mut membership)?);
        }
        for unpublished_seq in first_unpublished_seq..=seq {
            crate::core::storage::unpublished::activate(tx, self.device_id, unpublished_seq)?;
        }
        if !staged_hashes.is_empty() {
            self.cas.publish_staged_locations(tx, staged_hashes)?;
        }
        self.stage_retirement_changes(tx, &effects.retirement_targets)?;
        let discarded_local = if authority_changed {
            Vec::new()
        } else {
            self.stage_shadowed_local(tx, &effects.changed_files)?
        };
        match &mut preparation {
            CommitPreparation::Retirement(Some(finish))
            | CommitPreparation::AtomicLocal(finish) => finish(tx)?,
            _ => (),
        }
        let peer_update = self
            .content_access_live
            .prepare_peer_membership(&membership)?;
        #[cfg(test)]
        if sealed_pending != 0 {
            pending::crash_checkpoint("before_seal_commit");
        }
        publication_tx.commit()?;
        for _ in 0..of {
            crate::core::work_metrics::record_segment_seal(
                false,
                if ordinary {
                    crate::core::work_metrics::SegmentSealReason::Size
                } else {
                    crate::core::work_metrics::SegmentSealReason::Wait
                },
            );
        }
        if sealed_pending != 0 {
            crate::core::work_metrics::record_segment_seal(
                false,
                crate::core::work_metrics::SegmentSealReason::Wait,
            );
        }
        #[cfg(test)]
        if sealed_pending != 0 {
            pending::crash_checkpoint("after_seal_commit");
        }
        if sealed_pending != 0 {
            self.pending_observation = None;
        }
        published();
        self.membership = membership;
        self.schedule_full_storage_metadata();
        self.finish_shadowed_local(&discarded_local);
        if authority_changed {
            self.refresh_authority_with_enrollment(true, fresh_enrollment)?;
            self.reconcile_epoch()?;
        }
        peer_update.commit(&self.membership)?;
        Ok(effects)
    }

    /// Head descriptions for a path: the shown file's heads, then contenders.
    fn heads_at(&self, tx: &impl TxRead, files: &[LiveFile]) -> Result<Vec<HeadInfo>> {
        let mut heads = Vec::new();
        for live in files {
            let versions = {
                let mut ordered = apply::ordered_heads(tx, &live.state.heads)?;
                if let Some(position) = ordered
                    .iter()
                    .position(|version| version.record.id == live.current.record.id)
                {
                    let shown = ordered.remove(position);
                    ordered.insert(0, shown);
                }
                ordered
            };
            for version in versions {
                heads.push(self.head_info(&version));
            }
        }
        Ok(heads)
    }

    fn head_info(&self, version: &StoredVersion) -> HeadInfo {
        HeadInfo {
            file: version.record.file,
            version: version.record.id,
            origin_device: version.device,
            origin_name: self.membership.name(&version.device).map(str::to_owned),
            time_ms: version.time_ms,
            is_tombstone: version.record.is_tombstone(),
        }
    }

    fn validate_version_identities(&self, records: &[IndexRecord]) -> Result<()> {
        validate_version_identities(self.genesis_key_epoch, &self.epoch_keys, records)
    }

    fn require_enrollment_anchor(&self) -> Result<()> {
        let tx = self.db.read()?;
        if enrollment_anchor_pending(&tx)?.is_some() {
            return Err(Error::Locked(
                "This device is receive-only until it admits the enrollment anchor".into(),
            ));
        }
        if crate::core::storage::anchor_locks::store_recovery_handoff_pending(&tx)? {
            return Err(Error::Locked(
                "This device is receive-only while verifying anchors for recovery".into(),
            ));
        }
        Ok(())
    }

    /// A device does not rely on a fenced pack. It publishes no locator into
    /// one, and it commits a version one of whose units has only fenced
    /// locations only when it holds the body, which a later upload stores in a
    /// new pack.
    fn refuse_fenced_reliance(&self, records: &[IndexRecord]) -> Result<()> {
        if !records.is_empty() {
            self.require_enrollment_anchor()?;
        }
        let tx = self.db.read()?;
        let mut fenced = None;
        for record in records {
            match record {
                IndexRecord::PackLocator(locator) => {
                    let fenced = match &fenced {
                        Some(fenced) => fenced,
                        None => {
                            fenced.insert(crate::core::storage::anchor_locks::fenced_objects(&tx)?)
                        }
                    };
                    if fenced.contains(&locator.pack) {
                        return Err(Error::Locked(
                            "A fenced pack cannot receive a locator".into(),
                        ));
                    }
                }
                IndexRecord::Version(version) => {
                    for unit in version.content().map_or(&[][..], |body| &body.units) {
                        // Only a fenced-only unit needs a local ciphertext check.
                        // A unit is named by its plaintext, so a write of bytes
                        // a fenced pack held seals the same unit again; its
                        // staged ciphertext goes up in a new pack.
                        if positions::fenced_only(&tx, &unit.id)?
                            && !self.cas.holds_staged_chunk(&unit.id)?
                            && !self.cas.has_cached_chunk(&unit.id)?
                        {
                            return Err(Error::ContentExpired);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn replay_identity_projection(
        &self,
        tx: &WriteTx<'_>,
        membership: &mut MembershipView,
    ) -> Result<Vec<FileId>> {
        let mut changed = tx
            .all_file_states()?
            .into_iter()
            .map(|(key, _)| Ok(FileId(crate::core::helpers::try_bytes_into(&key)?)))
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        let master = self
            .epoch_keys
            .get(&self.genesis_key_epoch)
            .ok_or_else(|| Error::Corrupted("Identity replay master key is missing".into()))?;
        devices::replay_derived(
            tx,
            membership,
            self.vault_id,
            self.device_id,
            &self.index_keys,
            master,
            false,
        )?;
        for (key, _) in tx.all_file_states()? {
            changed.insert(FileId(crate::core::helpers::try_bytes_into(&key)?));
        }
        Ok(changed.into_iter().collect())
    }

    fn new_path_identity(
        &self,
        entry_kind: crate::core::index::EntryKind,
    ) -> Result<(FileId, crate::core::index::ObjectIdentity)> {
        let master = self
            .epoch_keys
            .get(&self.genesis_key_epoch)
            .ok_or_else(|| Error::Corrupted("Master key is missing".into()))?;
        let key = crate::core::index::ObjectIdentityKey::from_master(master)?;
        let identity = crate::core::index::ObjectIdentity::new_path(entry_kind)?;
        Ok((key.file_id(&identity)?, identity))
    }

    fn new_path_record(&self, path: String, body: VersionBody) -> Result<VersionRecord> {
        let (file, identity) = self.new_path_identity(body.entry_kind())?;
        VersionRecord::new_with_identity(file, Vec::new(), path, body, identity)
    }

    /// Publish a new content version, reusing references.
    fn republish(&mut self, live: &LiveFile, path: &str, body: ContentBody) -> Result<()> {
        let record = path_version(
            &self.db.read()?,
            live.file,
            live.state.heads.clone(),
            path.to_owned(),
            VersionBody::Content(body),
        )?;
        self.commit(vec![IndexRecord::Version(record)]).map(drop)
    }
}

impl Vault {
    /// Directory holding this vault's local database and content cache.
    pub fn local_path(&self) -> &std::path::Path {
        &self.path
    }

    /// Whether an admitted anchor compaction left manifest pages waiting to be re-sent.
    pub fn manifest_resend_due(&self) -> Result<bool> {
        let inner = self.lock_inner()?;
        crate::core::storage::manifest_pages::resend_due(&inner.db.read()?)
    }

    /// The sponsor's head still required before this device can write.
    pub fn enrollment_anchor_pending(&self) -> Result<Option<[u8; 32]>> {
        let inner = self.lock_inner()?;
        enrollment_anchor_pending(&inner.db.read()?)
    }

    #[cfg(feature = "sync")]
    pub(crate) fn require_enrollment_anchor(&self) -> Result<()> {
        self.lock_inner()?.require_enrollment_anchor()
    }

    #[cfg(feature = "work-metrics")]
    #[doc(hidden)]
    pub fn measure_version_witnesses(&self) -> Result<serde_json::Value> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        crate::core::storage::checkpoint_merge::measure_version_witnesses(&tx)
    }

    fn lock_inner(&self) -> Result<MutexGuard<'_, VaultInner>> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
        inner.check()?;
        Ok(inner)
    }

    /// Whether two handles belong to the same live unlock session.
    pub fn shares_state_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Create a new vault with a new device identity.
    pub fn create(path: impl AsRef<std::path::Path>, password: &str) -> Result<Self> {
        Self::create_with_options(path, password, VaultCreateOptions::default())
            .map(|(vault, _)| vault)
    }

    /// Create a vault using an injected clock for retirement and publications.
    pub fn create_with_clock(
        path: impl AsRef<std::path::Path>,
        password: &str,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let master_key = random_key();
        let genesis_epoch = devices::epoch_id(&master_key);
        Self::create_device(
            path,
            password,
            VaultId::random(),
            genesis_epoch,
            &[(genesis_epoch, master_key)],
            VaultCreateOptions::default(),
            clock,
        )
        .map(|(vault, _)| vault)
    }

    /// Create a vault and the recovery key that can reset this device's password.
    ///
    /// Show the key to the user once; it is not stored in readable form.
    pub fn create_with_recovery_key(
        path: impl AsRef<std::path::Path>,
        password: &str,
    ) -> Result<(Self, RecoveryKey)> {
        let options = VaultCreateOptions {
            recovery_key: true,
            ..VaultCreateOptions::default()
        };
        let (vault, recovery) = Self::create_with_options(path, password, options)?;
        let recovery =
            recovery.ok_or_else(|| Error::Other("Recovery key was not created".into()))?;
        Ok((vault, recovery))
    }

    /// Create a vault with explicit creation choices. The recovery key, when
    /// requested, is returned once and is not stored in readable form.
    pub fn create_with_options(
        path: impl AsRef<std::path::Path>,
        password: &str,
        options: VaultCreateOptions,
    ) -> Result<(Self, Option<RecoveryKey>)> {
        let master_key = random_key();
        let genesis_epoch = devices::epoch_id(&master_key);
        Self::create_device(
            path,
            password,
            VaultId::random(),
            genesis_epoch,
            &[(genesis_epoch, master_key)],
            options,
            Arc::new(SystemClock),
        )
    }

    fn create_device(
        path: impl AsRef<std::path::Path>,
        password: &str,
        vault_id: VaultId,
        genesis_key_epoch: KeyEpoch,
        epoch_keys: &[(KeyEpoch, Zeroizing<[u8; 32]>)],
        options: VaultCreateOptions,
        clock: Arc<dyn Clock>,
    ) -> Result<(Self, Option<RecoveryKey>)> {
        crate::core::crypto::memory::harden_process_memory()?;
        let path = path.as_ref().to_path_buf();
        if path.as_os_str().is_empty() {
            return Err(Error::InvalidPath("Vault directory cannot be empty".into()));
        }
        let mut directories_to_sync = vec![path.clone()];
        let mut ancestor = path.as_path();
        while !ancestor.exists() {
            let parent = ancestor
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            directories_to_sync.push(parent.to_path_buf());
            ancestor = parent;
        }
        std::fs::create_dir_all(&path)
            .map_err(|e| Error::io(format!("Failed to create vault directory: {}", e)))?;
        if MetadataStore::vault_metadata_exists(&path) {
            return Err(Error::AlreadyExists("Vault already exists".to_string()));
        }
        if options.description.write_description {
            crate::core::format::write_description(&path)?;
        }
        let owner = crate::core::owner::OwnerLease::acquire(&path)?;
        let mut db = MetadataStore::create_in_vault_dir(&path)?;
        let cas = Arc::new(ContentAddressedStorage::create_shared(&path, &db)?);
        let local_key = random_key();
        let device = DeviceKey::generate()?;
        let (key_manager, config) = password_config(
            password,
            &local_secrets(device.seed_bytes(), &local_key),
            None,
        )?;
        drop(key_manager);
        db.put_vault_config(&config)?;
        db.unlock(&local_key, false)?;
        let device_id = device.device_id();
        let device_name = format!(
            "device-{}",
            device_id.to_string()[8..]
                .chars()
                .take(8)
                .collect::<String>()
        );
        {
            let tx = db.write()?;
            tx.put_identity(&Identity {
                vault_id,
                device_seed: *device.seed_bytes(),
                device_name: device_name.clone(),
                trust_anchor: crate::core::index::membership::TrustAnchor {
                    vault_id,
                    genesis_device: device_id,
                    genesis_hash: [0; 32],
                },
                genesis_key_epoch,
            })?;
            crate::core::storage::source_index::initialize_empty_candidate_marker(&tx)?;
            remote_packs::initialize_full_pending_index(&tx)?;
            for (epoch, key) in epoch_keys {
                tx.put_epoch_key(*epoch, key)?;
            }
            tx.commit()?;
        }
        let mut inner = Self::build_inner(
            db,
            cas,
            device,
            device_name,
            vault_id,
            local_key,
            Arc::new(Mutex::new(owner)),
        )?;
        inner.clock = clock;
        let sealed_epoch_key_bundle = devices::seal_admission_keys(
            &inner.device()?.kx_public(),
            &inner.epoch_keys,
            &vault_id,
            genesis_key_epoch,
            device_id,
        )?;
        let member = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::Admin,
            device: device_id,
            name: inner.device_name.clone(),
            kx_pk: inner.device()?.kx_public(),
            role: Role::Full,
            max_format: crate::core::wire::LOCAL_MAX_FORMAT,
            readable_content_schemes: None,
            added_by: device_id,
            sealed_epoch_key_bundle,
            recovery_proof: vec![],
            enrollment_epoch: genesis_key_epoch,
        };
        inner.commit(vec![IndexRecord::Genesis, IndexRecord::Member(member)])?;
        // Genesis never names a recovery key. Requested recovery is set up in
        // the next segment like any later setup: a new epoch and a rotation
        // signed by the new key over the now-known trust anchor.
        let recovery = options
            .recovery_key
            .then(RecoveryKey::generate)
            .transpose()?;
        if let Some(recovery) = &recovery {
            inner.commit_recovery_rotation(recovery)?;
        }
        // A new vault keeps no preparation without a store; settle the empty
        // store set now so the first open has nothing to write.
        inner.settle_staging_without_store()?;
        for directory in directories_to_sync {
            crate::core::storage::sync_directory(&directory).map_err(Error::Io)?;
        }
        inner.owner_lease()?.publish()?;
        Ok((
            Self {
                path,
                audit: inner.audit_manager.clone(),
                inner: Arc::new(Mutex::new(inner)),
                writes: Arc::default(),
                publisher_owner: None,
            }
            .attach_publisher()?,
            recovery,
        ))
    }

    fn build_inner(
        db: MetadataStore,
        cas: Arc<ContentAddressedStorage>,
        device: DeviceKey,
        device_name: String,
        vault_id: VaultId,
        local_key: Zeroizing<[u8; 32]>,
        owner: Arc<Mutex<crate::core::owner::OwnerLease>>,
    ) -> Result<VaultInner> {
        let (epoch_keys, trust_anchor, genesis_key_epoch) = {
            let tx = db.read()?;
            if let Some(own) = tx.frontier(&device.device_id())? {
                crate::core::storage::source_clocks::read(
                    &tx,
                    crate::core::index::SegmentRef {
                        device: device.device_id(),
                        seq: own.seq,
                        hash: own.hash,
                    },
                )?;
            }
            let identity = tx.identity()?;
            (
                tx.epoch_keys()?,
                identity.trust_anchor,
                identity.genesis_key_epoch,
            )
        };
        let epoch_keys: BTreeMap<_, _> = epoch_keys.into_iter().collect();
        let (epoch_keys, index_keys) = retain_epoch_keys(&epoch_keys)?;
        if let Some(master) = epoch_keys.get(&genesis_key_epoch) {
            db.initialize_object_identity(master)?;
        }
        let current_epoch = if epoch_keys.contains_key(&genesis_key_epoch) {
            genesis_key_epoch
        } else {
            *epoch_keys
                .keys()
                .next_back()
                .ok_or_else(|| Error::Corrupted("Vault has no key epoch".into()))?
        };
        let format_blocks = sync::load_format_blocks(&db)?;
        let format_stop_required = sync::load_format_stop_required(&db)?;
        let audit_manager = crate::core::audit::manager::AuditManager::load(&db)?;
        let vault_path = owner
            .lock()
            .map_err(|_| Error::Locked("Owner lease is unavailable".into()))?
            .vault_path()
            .to_path_buf();
        let staging_space = staging_space::StagingSpace::new(&vault_path);
        cas.set_located_reader(Arc::new(remote_packs::LocatedReader::new(
            &vault_path,
            db.weak_reader()?,
            device.device_id(),
            staging_space.clone(),
        )?))?;
        let mut inner = VaultInner {
            db,
            cas,
            chunker: ChunkingStrategy::default(),
            write_options: VaultWriteOptions::default(),
            remote_packs: std::collections::BTreeMap::new(),
            staged_publication_pending: false,
            staging_space,
            full_storage_io: Arc::default(),
            full_storage_pending: false,
            full_storage_configured: false,
            checkpoint_inputs: BTreeMap::new(),
            handles: handles::HandleRegistry::default(),
            return_pins: Default::default(),
            content_activity: Arc::new(content_activity::ContentActivity::default()),
            content_io: Arc::default(),
            content_keys: Mutex::default(),
            unit_cache: unit_cache::UnitPlaintextCache::new(
                VaultWriteOptions::default().plaintext_unit_cache_max_bytes,
            ),
            page_tables: range::PageOffsetCache::new(),
            device_id: device.device_id(),
            device: Some(device),
            device_name,
            vault_id,
            trust_anchor,
            genesis_key_epoch,
            epoch_keys,
            index_keys,
            epoch_key_pool: Default::default(),
            pending_key_segments: BTreeMap::new(),
            format_blocks,
            format_stop_required,
            approved_upgrade: Default::default(),
            current_epoch,
            membership: MembershipView::default(),
            frozen_membership_cache: Default::default(),
            checkpoint_authority_cache: Default::default(),
            authority_headers: Default::default(),
            recovery_reclamation_observations: BTreeMap::new(),
            local_key: crate::core::crypto::memory::LockedKey::new(&local_key)?,
            unlocked: true,
            sealed: false,
            content_access_live: Arc::new(AccessState::live()),
            server_heat: BTreeMap::new(),
            clock: Arc::new(SystemClock),
            publisher_signal: Arc::default(),
            pending_observation: None,
            historical_candidate_sources_audited: false,
            rules: local_only::RuleCache::default(),
            audit_generation: None,
            audit_manager,
            owner,
        };
        inner.refresh_unit_verifier()?;
        inner.refresh_return_pins()?;
        Ok(inner)
    }

    /// Open an existing vault.
    ///
    /// Returns `Error::InvalidPassword` if the password is incorrect.
    pub fn open(path: impl AsRef<std::path::Path>, password: &str) -> Result<Self> {
        Self::open_with_clock(path, password, Arc::new(SystemClock))
    }

    /// Open a vault using an injected clock for retirement and publications.
    pub fn open_with_clock(
        path: impl AsRef<std::path::Path>,
        password: &str,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let owner = crate::core::owner::OwnerLease::acquire(&path)?;
        let db = MetadataStore::open_in_vault_dir(&path)?;
        let config = db
            .get_vault_config()?
            .ok_or_else(|| Error::Corrupted("Vault config not found".to_string()))?;
        let (_, secrets) = unlock_vault_config(&config, password)?;
        let local_key = Zeroizing::new(crate::core::helpers::try_bytes_into(&secrets[32..])?);
        let vault = Self::open_with_local_key_and_clock(path, db, local_key, clock, owner)?;
        if vault.lock_inner()?.device()?.seed_bytes().as_slice() != &secrets[..32] {
            return Err(Error::Corrupted("Local password identity mismatch".into()));
        }
        Ok(vault)
    }

    fn open_with_local_key(
        path: PathBuf,
        db: MetadataStore,
        local_key: Zeroizing<[u8; 32]>,
        owner: crate::core::owner::OwnerLease,
    ) -> Result<Self> {
        Self::open_with_local_key_and_clock(path, db, local_key, Arc::new(SystemClock), owner)
    }

    fn open_with_local_key_and_clock(
        path: PathBuf,
        mut db: MetadataStore,
        local_key: Zeroizing<[u8; 32]>,
        clock: Arc<dyn Clock>,
        owner: crate::core::owner::OwnerLease,
    ) -> Result<Self> {
        let owner = Arc::new(Mutex::new(owner));
        loop {
            db.unlock(&local_key, true)?;
            if !db.db.prefers_row_grouping() && !db.version_locations_ungrouped() {
                db.unpack_version_locations()?;
            }
            Self::compact_reclaimed_checkpoint(&mut db)?;
            let cas = Arc::new(ContentAddressedStorage::open_shared(&path, &db)?);
            let identity = db.read()?.identity()?;
            let device = DeviceKey::from_seed(&identity.device_seed)?;
            let mut inner = Self::build_inner(
                db,
                cas,
                device,
                identity.device_name.clone(),
                identity.vault_id,
                local_key.clone(),
                owner.clone(),
            )?;
            inner.clock = clock.clone();
            remote_packs::recover_open_packs(&path, &mut inner)?;
            inner.cas.recover_received_units()?;
            inner.restore_staged_publication_pending()?;
            inner.load_full_storage_configuration()?;
            inner.restore_full_storage_pending()?;
            inner.refresh_authority(false)?;
            inner.restore_head_anchor_pages(&path)?;
            inner.settle_staging_without_store()?;
            for claim in inner.current_claims()? {
                if claim.can_object
                    && !claim.objected
                    && claim.decision == RecoveryDecision::Pending
                {
                    tracing::warn!(claim_device = %claim.claim.device, claim_seq = claim.claim.seq, paused = claim.paused_at.is_some(), "Recovery management notice requires attention; use recovery claims, accept or object");
                }
            }
            inner
                .db
                .get_vault_config()?
                .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
            inner.owner_lease()?.publish()?;
            let vault = Self {
                path: path.clone(),
                audit: inner.audit_manager.clone(),
                inner: Arc::new(Mutex::new(inner)),
                writes: Arc::default(),
                publisher_owner: None,
            };
            if let Err(error) = vault.audit_unlock_barrier() {
                let _ = vault.clone().close();
                return Err(error);
            }
            let reclaimed = vault.resume_checkpoint_local_cleanup()?;
            vault.resume_checkpoint_input_build_retirement()?;
            if !reclaimed {
                return vault.attach_publisher();
            }
            // No publisher or external reader has been attached. Drop both shared
            // database owners and reopen under the same lease for compaction.
            vault.audit.shutdown()?;
            drop(vault);
            db = MetadataStore::open_in_vault_dir(&path)?;
        }
    }

    /// Discovery information for this vault's owning process.
    pub fn owner_info(&self) -> Result<crate::core::owner::OwnerInfo> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?
            .owner_lease()?
            .info())
    }

    /// Advertise an already-listening local API and its protected token file.
    ///
    /// The endpoint and token must belong to this vault's private owner scope.
    pub fn publish_local_endpoint(
        &self,
        endpoint: crate::core::owner::LocalEndpoint,
        token_file_path: impl AsRef<std::path::Path>,
    ) -> Result<()> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
        if !inner.unlocked && !inner.sealed {
            return Err(Error::Locked("Vault is closed".into()));
        }
        let result = inner
            .owner_lease()?
            .publish_endpoint(endpoint, token_file_path.as_ref());
        result
    }

    /// Withdraw local API discovery without releasing database ownership.
    pub fn clear_local_endpoint(&self) -> Result<()> {
        self.inner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?
            .owner_lease()?
            .clear_endpoint()
    }

    /// Read a whole file into memory.
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.audited_vec_read(|| {
            let result: Result<Vec<u8>> = (|| {
                struct MemoryWriter(Vec<u8>);
                impl std::io::Write for MemoryWriter {
                    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                        self.0.try_reserve(bytes.len()).map_err(|_| {
                            std::io::Error::other("File does not fit in memory; use read_to_writer")
                        })?;
                        self.0.extend_from_slice(bytes);
                        Ok(bytes.len())
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }
                let mut writer = MemoryWriter(Vec::new());
                self.read_to_writer(path, &mut writer)?;
                Ok(writer.0)
            })();
            if result.is_err() {
                crate::core::audit::scope::output(
                    0,
                    crate::core::audit::AuditCountAccuracy::ExactAtBoundary,
                );
            }
            result
        })
    }

    /// Stream authenticated plaintext to a writer without loading the whole file.
    ///
    /// Each unit is authenticated before writing. A failure can leave a partial
    /// destination; callers publishing files should write a temporary file first.
    pub fn read_to_writer<W: std::io::Write>(&self, path: &str, writer: W) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Read, || {
            self.open_file_handle(path)?.read_to_writer(writer)
        })
    }

    /// Metadata and heads of the file shown at `path`.
    pub fn get_file_info(&self, path: &str) -> Result<FileInfo> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let db = {
                let inner = self.lock_inner()?;
                inner.db.clone()
            };
            let tx = db.read()?;
            let path = existing_path_in_tx(&tx, path)?;
            directories::note_parent(&tx, &path)?;
            let files = live_files_at(&tx, &path)?;
            if files.is_empty() {
                if let Some(entry) =
                    local_entries::by_path(&tx, &path)?.filter(|entry| !entry.is_directory())
                {
                    let inner = self.lock_inner()?;
                    return inner.local_file_info(&entry);
                }
                if local_only::directory_exists(&tx, &path)? {
                    return Err(Error::IsDirectory);
                }
                return Err(Error::not_found(&path));
            }
            let live = files.first().ok_or_else(|| Error::not_found(&path))?;
            let body = live.body()?;
            crate::core::audit::scope::observe(
                Some(live.file),
                Some(live.current.record.id),
                None,
                Some(body.size),
            );
            let dir_conflict = usize::from(crate::core::storage::namespace_index::dir_exists(
                &tx, &path,
            )?);
            let mut raw_heads = Vec::new();
            for item in &files {
                let mut ordered = apply::ordered_heads(&tx, &item.state.heads)?;
                if let Some(position) = ordered
                    .iter()
                    .position(|version| version.record.id == item.current.record.id)
                {
                    let shown = ordered.remove(position);
                    ordered.insert(0, shown);
                }
                raw_heads.extend(ordered);
            }
            drop(tx);
            let heads = {
                let inner = self.lock_inner()?;
                raw_heads
                    .iter()
                    .map(|version| inner.head_info(version))
                    .collect()
            };
            Ok(FileInfo {
                path,
                file: live.file,
                version: live.current.record.id,
                size: body.size,
                mtime_ns: body.mtime_ns,
                executable: body.executable,
                // Scheme 1 is the only content scheme; it uses XChaCha20-Poly1305.
                encryption: EncryptionAlgorithm::XChaCha20Poly1305,
                conflict_count: files
                    .iter()
                    .map(|item| item.state.heads.len())
                    .sum::<usize>()
                    .saturating_sub(1)
                    + dir_conflict,
                heads,
                local_only: false,
                content_type: body.content_type.clone(),
                attributes: body.attributes.clone(),
            })
        })
    }

    /// Metadata of the shown file, its concurrent heads and path contenders.
    pub fn head(&self, path: &str) -> Result<FileInfo> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            self.get_file_info(path)
        })
    }

    /// Return the policy used for future writes, independent of stored readers.
    pub fn write_options(&self) -> Result<VaultWriteOptions> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            let mut options = inner.write_options.clone();
            options.chunking = inner.chunker.clone();
            Ok(options)
        })
    }

    /// Change future-write choices without rewriting existing data or history.
    pub fn set_write_options(&self, options: VaultWriteOptions) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            options.validate()?;
            let mut inner = self.lock_inner()?;
            if options.publisher != inner.write_options.publisher {
                inner.flush_pending_records()?;
            }
            if options.remote_packs != inner.write_options.remote_packs {
                while inner.flush_remote_pack(true)?.is_some() {}
            }
            inner
                .unit_cache
                .set_max_bytes(options.plaintext_unit_cache_max_bytes);
            inner.chunker = options.chunking.clone();
            inner.write_options = options;
            Ok(())
        })
    }

    /// Write a file, detecting its content type, under the local-only rules.
    pub fn write_file(&self, path: &str, data: &[u8]) -> Result<()> {
        self.write_file_with(path, data, ContentType::Detect, Publish::Rules)
    }

    /// Write a file with an explicit content type; [`Publish::Force`]
    /// publishes it even when the local-only rules would keep a new file on
    /// this device.
    pub fn write_file_with(
        &self,
        path: &str,
        data: &[u8],
        content_type: ContentType,
        publish: Publish,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Write, || {
            let _admission = self.writes.admit()?;
            let staged = self
                .prepare_write_with(path, content_type, publish)?
                .with_in_memory_body(data.len());
            self.commit_write(staged.read_from_reader(std::io::Cursor::new(data))?)
        })
    }

    /// Stream a file into a new version; the previous version stays visible
    /// until all new content is durable. An unchanged authenticated unit at
    /// the same ordinal reuses its ciphertext.
    pub fn write_from_reader<R: std::io::Read>(&self, path: &str, reader: R) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Write, || {
            self.write_from_reader_with(path, reader, ContentType::Detect, Publish::Rules)
        })
    }

    /// Stream with an advisory length; None retains the runtime default and EOF decides size.
    pub fn write_from_reader_with_size_hint<R: std::io::Read>(
        &self,
        path: &str,
        reader: R,
        size_hint_bytes: Option<u64>,
    ) -> Result<()> {
        self.write_from_reader_version_with_size_hint(
            path,
            reader,
            ContentType::Detect,
            Publish::Rules,
            size_hint_bytes,
        )
        .map(drop)
    }

    /// Stream a file like [`Self::write_from_reader`] with an explicit content
    /// type and publication choice.
    pub fn write_from_reader_with<R: std::io::Read>(
        &self,
        path: &str,
        reader: R,
        content_type: ContentType,
        publish: Publish,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.write_from_reader_version(path, reader, content_type, publish)
                .map(drop)
        })
    }

    /// Stream and commit one complete body, returning its exact published identity.
    pub fn write_from_reader_version<R: std::io::Read>(
        &self,
        path: &str,
        reader: R,
        content_type: ContentType,
        publish: Publish,
    ) -> Result<VersionId> {
        self.write_from_reader_version_with_size_hint(path, reader, content_type, publish, None)
    }

    /// Stream a complete body with an advisory length and return its published identity.
    pub fn write_from_reader_version_with_size_hint<R: std::io::Read>(
        &self,
        path: &str,
        reader: R,
        content_type: ContentType,
        publish: Publish,
        size_hint_bytes: Option<u64>,
    ) -> Result<VersionId> {
        self.audited(crate::core::audit::AuditOperation::Write, || {
            let _admission = self.writes.admit()?;
            let staged = self.prepare_write_with(path, content_type, publish)?;
            let staged = if size_hint_bytes.is_some() {
                staged.with_size_hint_bytes(size_hint_bytes)
            } else {
                staged
            };
            self.commit_write_version(staged.read_from_reader(reader)?)
        })
    }

    /// Copy content references to `destination` without fetching the body.
    pub fn copy_file(&self, source: &str, destination: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Copy, || {
            self.copy_file_with_overwrite(source, destination, true)
        })
    }

    /// Copy content references into an existing file, retaining its identity
    /// and history. Unlike a new file copy, this updates already open inodes.
    pub fn copy_file_contents(&self, source: &str, destination: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Copy, || {
            let mut inner = self.lock_inner()?;
            let source = existing_path(&inner, source)?;
            let destination = existing_path(&inner, destination)?;
            let located = inner.locate_or_not_found(&source)?;
            let body = located.body()?.clone();
            let target = inner.locate_or_not_found(&destination)?;
            if source == destination {
                return Ok(());
            }
            if matches!(located, Located::Local(_)) != matches!(target, Located::Local(_)) {
                return self
                    .copy_by_rewrite(inner, &destination, &body, Publish::Rules)
                    .map(drop);
            }
            match target {
                Located::Local(entry) => inner.local_replace_body(&entry, body).map(drop),
                Located::Shared(live) => {
                    let records = conflicts::content_records(
                        &inner.db.read()?,
                        live.file,
                        &destination,
                        body,
                        live.current.record.identity.clone(),
                    )?;
                    inner.commit(records).map(drop)
                }
            }
        })
    }

    /// Copy a file, optionally refusing an existing destination.
    pub fn copy_file_with_overwrite(
        &self,
        source: &str,
        destination: &str,
        overwrite: bool,
    ) -> Result<()> {
        self.copy_file_reference(source, destination, overwrite, None)
            .map(drop)
    }

    #[cfg(feature = "s3-gateway")]
    pub(crate) fn copy_current_file_version(
        &self,
        source: &str,
        destination: &str,
        expected: VersionId,
    ) -> Result<VersionId> {
        self.copy_file_reference(source, destination, true, Some(expected))
    }

    fn copy_file_reference(
        &self,
        source: &str,
        destination: &str,
        overwrite: bool,
        expected: Option<VersionId>,
    ) -> Result<VersionId> {
        self.audited(crate::core::audit::AuditOperation::Copy, || {
            let mut inner = self.lock_inner()?;
            let source = existing_path(&inner, source)?;
            let destination = destination_path(&inner, destination)?;
            let source_file = inner.locate_or_not_found(&source)?;
            let source_version = match &source_file {
                Located::Local(entry) => entry.version(),
                Located::Shared(live) => live.current.record.id,
            };
            if expected.is_some_and(|expected| expected != source_version) {
                return Err(Error::ConflictError("Copy source changed".into()));
            }
            let target = inner.locate_file(&destination)?;
            if source == destination || (target.is_some() && !overwrite) {
                return if overwrite {
                    Ok(source_version)
                } else {
                    Err(Error::already_exists(&destination))
                };
            }
            let body = source_file.body()?.clone();
            let target_local = match &target {
                Some(Located::Local(_)) => true,
                Some(Located::Shared(_)) => false,
                None => inner.places_local_only(&destination, false, Publish::Rules)?,
            };
            if matches!(source_file, Located::Local(_)) != target_local {
                return self.copy_by_rewrite(inner, &destination, &body, Publish::Rules);
            }
            match target {
                Some(Located::Local(entry)) => {
                    Ok(inner.local_replace_body(&entry, body)?.version())
                }
                None if inner.places_local_only(&destination, false, Publish::Rules)? => {
                    Ok(inner.local_create_file(&destination, body)?.version())
                }
                _ => {
                    let (file, identity) =
                        inner.new_path_identity(crate::core::index::EntryKind::File)?;
                    let records = conflicts::content_records(
                        &inner.db.read()?,
                        file,
                        &destination,
                        body,
                        identity,
                    )?;
                    let Some(IndexRecord::Version(version)) = records.last() else {
                        return Err(Error::Corrupted("Copy version is missing".into()));
                    };
                    let id = version.id;
                    inner.commit(records)?;
                    Ok(id)
                }
            }
        })
    }

    /// Copy across the local-only boundary by reading the plaintext and
    /// writing it again, so local-only and shared content never share units
    /// or ciphertext. The source body is captured under the caller's lock, so
    /// the copy holds the version the caller located even if the source
    /// changes while it is written.
    fn copy_by_rewrite(
        &self,
        mut inner: MutexGuard<'_, VaultInner>,
        destination: &str,
        body: &ContentBody,
        publish: Publish,
    ) -> Result<VersionId> {
        let snapshot = handles::capture_read_snapshot_locked(&mut inner, &self.inner, body)?;
        drop(inner);
        let content_type = crate::core::attributes::ContentType::Given(body.content_type.clone());
        let (reader, mut writer) = std::io::pipe()?;
        std::thread::scope(|scope| {
            let reading = scope.spawn(move || {
                let result = snapshot.read_to_writer(&mut writer);
                drop(writer);
                result
            });
            // A read that ends early must not publish a short copy.
            let reader = ExactLengthReader {
                inner: reader,
                remaining_bytes: body.size,
            };
            let written = self.write_from_reader_version_with_size_hint(
                destination,
                reader,
                content_type,
                publish,
                Some(body.size),
            );
            let read = reading
                .join()
                .map_err(|_| Error::Other("Copy reader panicked".into()))?;
            read?;
            written
        })
    }

    /// Delete the file shown at `path` by publishing a tombstone.
    pub fn delete_file(&self, path: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Delete, || {
            self.delete_file_version(path).map(drop)
        })
    }

    /// Delete the shown file and return the exact shared tombstone identity.
    /// Local-only deletion has no retained shared version and returns `None`.
    pub fn delete_file_version(&self, path: &str) -> Result<Option<VersionId>> {
        self.audited(crate::core::audit::AuditOperation::Delete, || {
            let mut inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let live = match inner.locate_or_not_found(&path)? {
                Located::Shared(live) => live,
                Located::Local(entry) => return inner.local_remove(&[entry]).map(|()| None),
            };
            let record = path_version(
                &inner.db.read()?,
                live.file,
                live.state.heads.clone(),
                path,
                VersionBody::FileTombstone,
            )?;
            let version = record.id;
            inner.commit(vec![IndexRecord::Version(record)])?;
            Ok(Some(version))
        })
    }

    /// Delete several files in one segment; missing paths are skipped.
    /// Returns the number of files deleted.
    pub fn delete_files_batch(&self, paths: &[&str]) -> Result<usize> {
        self.audited(crate::core::audit::AuditOperation::Delete, || {
            let mut inner = self.lock_inner()?;
            let mut records = Vec::new();
            let mut local = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            {
                let tx = inner.db.read()?;
                for path in paths {
                    let path = existing_path(&inner, path)?;
                    if !seen.insert(path.clone()) {
                        continue;
                    }
                    if let Some(live) = live_file(&tx, &path)? {
                        records.push(IndexRecord::Version(path_version(
                            &inner.db.read()?,
                            live.file,
                            live.state.heads.clone(),
                            path,
                            VersionBody::FileTombstone,
                        )?));
                    } else if let Some(entry) =
                        local_entries::by_path(&tx, &path)?.filter(|entry| !entry.is_directory())
                    {
                        local.push(entry);
                    }
                }
            }
            let count = records.len() + local.len();
            inner.commit(records)?;
            inner.local_remove(&local)?;
            Ok(count)
        })
    }

    /// Move a file; refuses an existing destination.
    pub fn move_file(&self, old_path: &str, new_path: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Move, || {
            self.move_file_with_overwrite(old_path, new_path, false)
        })
    }

    /// Move a file, optionally deleting files at the destination, in one segment.
    /// A move is a version with a new path; it creates no history or trash entry.
    pub fn move_file_with_overwrite(
        &self,
        old_path: &str,
        new_path: &str,
        overwrite: bool,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Move, || {
            let mut inner = self.lock_inner()?;
            let old_path = existing_path(&inner, old_path)?;
            let new_path = destination_path(&inner, new_path)?;
            let source = inner.locate_or_not_found(&old_path)?;
            if old_path == new_path {
                return Ok(());
            }
            let (targets, local_target) = {
                let tx = inner.db.read()?;
                let file = match &source {
                    Located::Shared(live) => live.file,
                    Located::Local(entry) => entry.id,
                };
                directories::note_move(&tx, file, &old_path, &new_path)?;
                (
                    live_files_at(&tx, &new_path)?,
                    local_entries::by_path(&tx, &new_path)?,
                )
            };
            if local_target.as_ref().is_some_and(LocalEntry::is_directory)
                || ((!targets.is_empty() || local_target.is_some()) && !overwrite)
            {
                return Err(Error::already_exists(&new_path));
            }
            let mut records = Vec::new();
            for target in targets {
                records.push(IndexRecord::Version(path_version(
                    &inner.db.read()?,
                    target.file,
                    target.state.heads.clone(),
                    new_path.clone(),
                    VersionBody::FileTombstone,
                )?));
            }
            let replaced: Vec<LocalEntry> = local_target.into_iter().collect();
            match source {
                Located::Shared(source) => {
                    let body = source.body()?.clone();
                    records.push(IndexRecord::Version(path_version(
                        &inner.db.read()?,
                        source.file,
                        source.state.heads.clone(),
                        new_path,
                        VersionBody::Content(body),
                    )?));
                    inner.commit(records)?;
                    inner.local_remove(&replaced)?;
                }
                // A move never changes whether an entry is local-only.
                Located::Local(entry) => {
                    inner.commit(records)?;
                    inner.local_move(&entry, &new_path, &replaced)?;
                }
            }
            Ok(())
        })
    }

    /// Move several files in one segment; missing sources and occupied
    /// destinations are skipped. Returns the number moved.
    pub fn move_files_batch(&self, operations: &[(&str, &str)]) -> Result<usize> {
        self.audited(crate::core::audit::AuditOperation::Move, || {
            let mut inner = self.lock_inner()?;
            let mut records = Vec::new();
            let mut local_moves = Vec::new();
            let mut moved = std::collections::BTreeSet::new();
            let mut occupied = std::collections::BTreeSet::new();
            {
                let tx = inner.db.read()?;
                for (old_path, new_path) in operations {
                    let old_path = existing_path(&inner, old_path)?;
                    let new_path = destination_path(&inner, new_path)?;
                    let Some(source) = live_file(&tx, &old_path)? else {
                        if let Some(entry) =
                            local_entries::by_path(&tx, &old_path)?.filter(|e| !e.is_directory())
                        {
                            if old_path != new_path
                                && !moved.contains(&entry.id)
                                && !occupied.contains(&new_path)
                                && live_file(&tx, &new_path)?.is_none()
                                && !local_entries::path_exists(&tx, &new_path)?
                            {
                                directories::note_move(&tx, entry.id, &old_path, &new_path)?;
                                moved.insert(entry.id);
                                occupied.insert(new_path.clone());
                                local_moves.push((entry, new_path));
                            }
                        }
                        continue;
                    };
                    if old_path == new_path
                        || moved.contains(&source.file)
                        || occupied.contains(&new_path)
                        || live_file(&tx, &new_path)?.is_some()
                        || local_entries::path_exists(&tx, &new_path)?
                    {
                        continue;
                    }
                    directories::note_move(&tx, source.file, &old_path, &new_path)?;
                    let body = source.body()?.clone();
                    moved.insert(source.file);
                    occupied.insert(new_path.clone());
                    records.push(IndexRecord::Version(path_version(
                        &inner.db.read()?,
                        source.file,
                        source.state.heads.clone(),
                        new_path,
                        VersionBody::Content(body),
                    )?));
                }
            }
            let count = records.len() + local_moves.len();
            inner.commit(records)?;
            for (entry, new_path) in local_moves {
                inner.local_move(&entry, &new_path, &[])?;
            }
            Ok(count)
        })
    }

    /// Set the modification time of the shown file, in signed Unix epoch
    /// nanoseconds.
    pub fn set_mtime(&self, path: &str, mtime_ns: i64) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Attributes, || {
            let mut inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let located = inner.locate_or_not_found(&path)?;
            let mut body = located.body()?.clone();
            if body.mtime_ns == mtime_ns {
                return Ok(());
            }
            body.mtime_ns = mtime_ns;
            match located {
                Located::Shared(live) => inner.republish(&live, &path, body),
                Located::Local(entry) => inner.local_replace_body(&entry, body).map(drop),
            }
        })
    }

    /// Set the executable attribute of the shown file.
    pub fn set_executable(&self, path: &str, executable: bool) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Attributes, || {
            let mut inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let located = inner.locate_or_not_found(&path)?;
            let mut body = located.body()?.clone();
            if body.executable == executable {
                return Ok(());
            }
            body.executable = executable;
            match located {
                Located::Shared(live) => inner.republish(&live, &path, body),
                Located::Local(entry) => inner.local_replace_body(&entry, body).map(drop),
            }
        })
    }

    /// Whether a file is shown at `path`.
    pub fn exists(&self, path: &str) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let Ok(path) = canonical(path) else {
                return Ok(false);
            };
            let db = {
                let inner = self.lock_inner()?;
                inner.db.clone()
            };
            let tx = db.read()?;
            let path = existing_path_in_tx(&tx, &path)?;
            if let Some(live) = live_file(&tx, &path)? {
                crate::core::audit::scope::observe(
                    Some(live.file),
                    Some(live.current.record.id),
                    None,
                    live.current.record.content().map(|b| b.size),
                );
                return Ok(true);
            }
            let entry = local_entries::by_path(&tx, &path)?.filter(|entry| !entry.is_directory());
            if let Some(entry) = entry.as_ref() {
                crate::core::audit::scope::observe(
                    Some(entry.id),
                    Some(entry.version()),
                    None,
                    entry.body.as_ref().map(|b| b.size),
                );
                return Ok(true);
            }
            directories::note_parent(&tx, &path)?;
            Ok(false)
        })
    }

    /// Every shown file, sorted by path.
    pub fn list_files(&self) -> Result<Vec<FileBrief>> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<Vec<FileBrief>> = (|| self.list_files_with_prefix(""))();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Shown files whose path starts with the literal `prefix`, sorted by path.
    pub fn list_files_with_prefix(&self, prefix: &str) -> Result<Vec<FileBrief>> {
        self.audited(crate::core::audit::AuditOperation::List, || {
            let result: Result<Vec<FileBrief>> = (|| {
                let prefix = prefix.trim_start_matches('/');
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                directories::note_scope(
                    &tx,
                    prefix.rsplit_once('/').map_or("", |(parent, _)| parent),
                )?;
                let mut files = Vec::new();
                for (_, entry) in tx.all_paths()? {
                    if !entry.path.starts_with(prefix) {
                        continue;
                    }
                    if let Some(live) = live_file(&tx, &entry.path)? {
                        files.push(FileBrief::new(entry.path, live.body()?.size));
                    }
                }
                for entry in local_entries::all(&tx)? {
                    if let Some(body) = &entry.body {
                        if entry.path.starts_with(prefix) {
                            files.push(FileBrief {
                                path: entry.path.clone(),
                                size: body.size,
                                local_only: true,
                            });
                        }
                    }
                }
                files.sort_by(|left, right| left.path.cmp(&right.path));
                Ok(files)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Authenticate a password against this device's wrapped local key.
    pub fn verify_password(&self, password: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Unlock, || {
            let inner = self.lock_inner()?;
            let config = inner
                .db
                .get_vault_config()?
                .ok_or_else(|| Error::Corrupted("Vault config not found".into()))?;
            let (_, key) =
                unlock_vault_config(&config, password).map_err(|_| Error::InvalidPassword)?;
            let difference = key[32..]
                .iter()
                .zip(inner.local_key.iter())
                .fold(0u8, |difference, (a, b)| difference | (a ^ b));
            if difference != 0 {
                return Err(Error::InvalidPassword);
            }
            Ok(())
        })
    }

    /// Close the vault: forget keys and revoke open handles.
    pub fn close(self) -> Result<()> {
        let _transition = self
            .audit
            .transition
            .lock()
            .map_err(|_| Error::Locked("Vault lifecycle unavailable".into()))?;
        // Buffered mount summaries precede the seal record in the stream.
        if let Ok(Some(hub)) = self.audit.hub.lock().map(|hub| hub.clone()) {
            hub.drain_coalescers();
        }
        let mut audit = if self.try_is_unlocked() != Some(true) {
            Ok(crate::core::audit::scope::AuditScope::disabled())
        } else {
            self.audit_scope(crate::core::audit::AuditOperation::Seal, false)
        };
        self.audit.block_admissions()?;
        let result = (|| {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| Error::Locked("Failed to acquire lock".into()))?;
            inner.publisher_signal.stop();
            if inner.unlocked {
                match inner.check_publication_format() {
                    Ok(()) => {
                        inner.flush_pending_records_for_reason(
                            crate::core::work_metrics::SegmentSealReason::Shutdown,
                        )?;
                    }
                    // The pending tail is already durable and can resume after upgrade.
                    Err(Error::UnsupportedFormat { .. }) => {}
                    Err(error) => return Err(error),
                }
            }
            inner.unlocked = false;
            inner.sealed = false;
            inner.content_access_live.close();
            *inner.frozen_membership_cache.get_mut() = Default::default();
            *inner.checkpoint_authority_cache.get_mut() = Default::default();
            *inner.authority_headers.get_mut() = Default::default();
            inner.unit_cache.close();
            inner.revoke_content_keys();
            inner.epoch_keys.clear();
            inner.index_keys.clear();
            inner.device = None;
            zeroize::Zeroize::zeroize(&mut *inner.local_key);
            inner.cas.clear_located_reader();
            inner.cas.clear_unit_verifier();
            inner.db.lock();
            inner.checkpoint_inputs.clear();
            inner.audit_generation = None;
            Ok(())
        })();
        let recorded = match audit.as_mut() {
            Ok(scope) => scope.finish(&result),
            Err(_) => Err(crate::core::audit::persistence::unavailable(None, None)),
        };
        let drained = self.audit.shutdown();
        result?;
        recorded?;
        drained
    }

    /// Get vault information
    pub fn info(&self) -> VaultInfo {
        let unlocked = self
            .inner
            .lock()
            .map(|inner| inner.unlocked)
            .unwrap_or(false);
        VaultInfo {
            path: self.path.clone(),
            version: crate::core::VERSION,
            unlocked,
            algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
            hash_algorithm: HashAlgorithm::Blake3,
        }
    }

    /// Read the existing unlock bit without waiting for another Core operation.
    /// Busy or poisoned state is unknown; it never grants bootstrap admission.
    pub fn try_is_unlocked(&self) -> Option<bool> {
        self.inner.try_lock().ok().map(|inner| inner.unlocked)
    }

    /// Change this device's password. Only the local key wrap changes.
    pub fn change_password(&mut self, old_password: &str, new_password: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.verify_password(old_password)?;
            let inner = self.lock_inner()?;
            let previous = inner
                .db
                .get_vault_config()?
                .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
            let (_, config) = password_config(
                new_password,
                &local_secrets(inner.device()?.seed_bytes(), &inner.local_key),
                Some(&previous),
            )?;
            inner.db.put_vault_config(&config)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[test]
fn local_crypto_password_and_unit_aad_authenticate_fields() -> Result<()> {
    let cipher = crate::core::crypto::ContentCipher::new(EncryptionAlgorithm::XChaCha20Poly1305);
    let key = [5; 32];
    let password_aad = local_wrap_aad(EncryptionAlgorithm::XChaCha20Poly1305);
    let (nonce, sealed) = cipher.encrypt_with_aad(b"secret", &password_aad, &key)?;
    assert_eq!(
        cipher.decrypt_with_aad(&sealed, &nonce, &password_aad, &key)?,
        b"secret"
    );
    let mut altered = password_aad.clone();
    altered[0] ^= 1;
    assert!(
        cipher
            .decrypt_with_aad(&sealed, &nonce, &altered, &key)
            .is_err()
    );
    let aad = |unit: &[u8; 32]| {
        crate::core::index::unit_aad(
            ContentScheme::V1,
            &VaultId([1; 16]),
            &SubtreeId::ROOT,
            &KeyEpoch([4; 32]),
            unit,
        )
    };
    let (nonce, sealed) = cipher.encrypt_with_aad(b"x", &aad(&[2; 32]), &key)?;
    assert_eq!(
        cipher.decrypt_with_aad(&sealed, &nonce, &aad(&[2; 32]), &key)?,
        b"x"
    );
    assert!(
        cipher
            .decrypt_with_aad(&sealed, &nonce, &aad(&[3; 32]), &key)
            .is_err()
    );
    Ok(())
}
