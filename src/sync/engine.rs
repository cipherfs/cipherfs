//! Index synchronization over per-device segment logs in a dumb store.
//!
//! Every device's log lives under `i/<device>/`. A round lists the logs above
//! what this device and the store already share, imports new segments in
//! chain order (retrying those whose dependencies arrive later in the same
//! round), and puts every held segment the store lacks. No lock, head object
//! or conditional write is involved, so any number of devices can run rounds
//! against one store at the same time.
//!
//! Metadata offers and complete content confirmations advance independently.
//! A content confirmation requires the version's metadata, authenticated causal
//! past, pack bytes and complete signed slot/catalogue publication. A partial
//! device relays held content and reports the rest as waiting; it never fetches
//! content just to relay it.
//!
//! Each round publishes this device's `SyncPosition` when it changed. A new
//! device replays original logs; optional native checkpoints are independently
//! authenticated through their separate import path.

use crate::sync::object_store::{
    Fetch, ObjectName, ObjectStore, ObjectStoreError, ObjectStoreResult, PutResult,
};
use crate::sync::pack_writer::FinishedPack;
use crate::sync::stored_artifact::{StoredArtifactError, publish_stored_artifact};
use cipherfs::core::format::StoreDescriptor;
use cipherfs::core::index::{DeviceId, Role, SEGMENT_PREFIX, SegmentRef, StoreId, VaultId};
use cipherfs::core::vault::PackLocatorIndex;
use cipherfs::core::{FileId, ImportOutcome, RemotePackPlacement, Vault};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub(crate) fn supported_object_name(name: &str) -> Option<ObjectName> {
    match ObjectName::parse_checked(name) {
        Ok(name) => Some(name),
        Err(_error) => {
            tracing::debug!(
                error_code = "unsupported_object_name",
                "Ignoring unsupported object name"
            );
            None
        }
    }
}

/// A synchronization failure leaves committed local changes available for retry.
#[derive(Debug, thiserror::Error)]
pub enum SyncEngineError {
    /// Local authentication, storage, or transaction failed.
    #[error("vault synchronization failed: {0}")]
    Core(#[from] cipherfs::core::Error),
    /// The object backend failed.
    #[error("object transport failed: {0}")]
    Transport(#[from] ObjectStoreError),
    /// The store holds objects of another vault.
    #[error("the store belongs to another vault")]
    ForeignStore,
}

/// State of a store's `cipherfs-store.json`, for display.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum StoreDescriptorStatus {
    /// Present, readable and written for this vault.
    Valid {
        /// Registered object-name encoding.
        name_encoding: String,
        /// Sequence shard width of physical store paths.
        #[serde(rename = "sequence_shard_digits")]
        sequence_shard_chars: u64,
        /// Hash shard width of physical checkpoint data paths.
        hash_shard_chars: u64,
    },
    /// Not written yet; the next synchronization writes it into an empty store.
    Absent,
    /// Written for another vault.
    ForeignVault,
    /// Unreadable, or a version, encoding or format this version does not know.
    Invalid {
        /// Why it cannot be used.
        reason: String,
    },
    /// The transport has no store root (a peer).
    NotApplicable,
    /// The store could not be reached.
    Unavailable {
        /// Transport failure.
        reason: String,
    },
}

/// Read a store's descriptor once and classify it; never writes.
pub fn store_descriptor_status(
    vault_id: VaultId,
    store: &dyn ObjectStore,
) -> StoreDescriptorStatus {
    match store.read_descriptor() {
        Err(ObjectStoreError::Unsupported(_)) => StoreDescriptorStatus::NotApplicable,
        Err(error) => StoreDescriptorStatus::Unavailable {
            reason: error.to_string(),
        },
        Ok(None) => StoreDescriptorStatus::Absent,
        Ok(Some(bytes)) => match StoreDescriptor::parse(&bytes) {
            Ok(descriptor) if descriptor.vault_id != vault_id => {
                StoreDescriptorStatus::ForeignVault
            }
            Ok(descriptor) => StoreDescriptorStatus::Valid {
                name_encoding: descriptor.name_encoding.text_id().to_owned(),
                sequence_shard_chars: descriptor.sequence_shard_chars,
                hash_shard_chars: descriptor.hash_shard_chars,
            },
            Err(error) => StoreDescriptorStatus::Invalid {
                reason: error.to_string(),
            },
        },
    }
}

impl From<StoredArtifactError> for SyncEngineError {
    fn from(error: StoredArtifactError) -> Self {
        match error {
            StoredArtifactError::Store(error) => Self::Transport(error),
            StoredArtifactError::Integrity | StoredArtifactError::InvalidListing => {
                Self::Transport(ObjectStoreError::Integrity)
            }
            StoredArtifactError::Incomplete => {
                Self::Transport(ObjectStoreError::Transport("artifact is incomplete"))
            }
            StoredArtifactError::LimitExceeded => Self::Core(cipherfs::core::Error::Unsupported(
                "Artifact exceeds the local logical budget".into(),
            )),
        }
    }
}

/// Exact metadata frontier deficit, without plaintext paths or bodies.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct MetadataConfirmationDeficit {
    pub device: String,
    pub required_sequence: u64,
    pub offered_sequence: u64,
    pub source_sequence: u64,
}

/// First unresolved dependency in the latest bounded confirmation pass.
/// Contains only the source position and a fixed reason, never paths, bodies
/// or a unit: a unit is named by its plaintext (format C6).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ContentConfirmationBlocker {
    pub device: String,
    pub segment_sequence: u64,
    pub reason: &'static str,
    pub metadata_deficit: Option<MetadataConfirmationDeficit>,
}

/// Exact confirmation levels for one immutable physical pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackConfirmation {
    pub pack: ObjectName,
    /// Exact bytes are present and confirmed by the storage provider.
    pub content_confirmed: bool,
    /// Byte confirmation plus complete authenticated publication and recovery metadata.
    pub fully_confirmed: bool,
}

/// Confirmation progress for the bounded pack page examined in an exchange.
/// This is not an inventory of the store's entire historical contents.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct ContentConfirmationProgress {
    pub checked_pack_count: u64,
    pub content_confirmed_pack_count: u64,
    pub fully_confirmed_pack_count: u64,
    pub content_confirmed_size_bytes: u64,
    pub fully_confirmed_size_bytes: u64,
    pub metadata_pending_size_bytes: u64,
    pub page_limited: bool,
}

/// A missing published pack whose damaged retry had required units unavailable locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LostPackPreparation {
    /// The exact published object name.
    pub pack: ObjectName,
    /// Required units unavailable during the attempted repair.
    pub missing_units_count: u64,
}

/// Work completed by one synchronization round.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncReport {
    /// Exact byte/full confirmation levels for at most 1024 examined packs.
    pub content_confirmation: ContentConfirmationProgress,
    pub(in crate::sync) confirmation_packs: BTreeSet<ObjectName>,
    /// Segments newly put into the store.
    pub uploaded_segments: u64,
    /// Bytes newly put into the store.
    pub uploaded_size_bytes: u64,
    /// Segments newly applied locally.
    pub applied_segments: u64,
    /// Listed segments that were already applied.
    pub duplicate_segments: u64,
    /// Segments left for a later round: not arrived yet or waiting for
    /// segments the store does not hold.
    pub pending_segments: u64,
    /// Authentic segments refused, such as a rollback or a non-member author.
    pub rejected_segments: u64,
    /// Content packs newly put into the store.
    pub uploaded_packs: u64,
    /// Damaged preparations waiting for the source units needed to repair them.
    pub lost_pack_preparations: Vec<LostPackPreparation>,
    /// Store content prefixes still awaiting a bounded confirmation page or
    /// an unavailable unit. Confirmation is retried next round.
    pub waiting_for_content_segments: u64,
    /// First unresolved dependency in the latest confirmation pass.
    pub content_blocker: Option<ContentConfirmationBlocker>,
    /// Actual durable store confirmation cursors after this round.
    pub store_index_frontier: BTreeMap<DeviceId, u64>,
    pub store_content_frontier: BTreeMap<DeviceId, u64>,
    /// A fully checked native checkpoint was atomically activated this round.
    pub checkpoint_loaded: bool,
    /// Native discovery or admission is waiting for another bounded round/object.
    pub checkpoint_deferred: bool,
    /// This device finished uploading a native checkpoint this round.
    pub checkpoint_published: bool,
    /// Devices declared dormant automatically in this round.
    pub dormant_declared_devices: Vec<DeviceId>,
    /// Full recovery proof exceeded this store's object limit; normal sync continued.
    pub recovery_proof_deferred: bool,
    /// This device published a changed `SyncPosition` this round.
    pub position_published: bool,
    /// Retirement evaluation and delayed store reclamation this round.
    pub gc: crate::sync::gc::StoreGcReport,
    /// Separate audit publication; never advances an index/content position.
    pub audit: crate::sync::audit::AuditPublishReport,
    /// Objects this process wrote that the provider has not confirmed yet.
    /// Empty for stores that need no upload confirmation.
    pub upload_backlog: crate::sync::UploadBacklogSummary,
    /// The round stopped at its content upload budget; more local content may
    /// be waiting, so a background loop should start the next round at once.
    pub content_budget_exhausted: bool,
    /// The round sealed open packs because content confirmation waits for
    /// them. Only the next round uploads them, so a background loop should
    /// start it at once instead of waiting for its poll interval.
    pub sealed_packs_waiting: bool,
}

// Segments visited per device and round above what this process already
// wrote. Written-but-unconfirmed objects are bounded by the upload backlog
// policy, never by the confirmed frontier.
const SYNC_INDEX_SEGMENT_MAX_COUNT: usize = 128;
const SYNC_CONTENT_SEGMENT_MAX_COUNT: usize = 128;
// Provider confirmations checked per device and round when advancing a mark.
const SYNC_INDEX_CONFIRMATION_MAX_COUNT: u64 = 1024;
const SYNC_PACK_UPLOAD_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Cache shared across all passes of a single synchronize_round.
#[derive(Default, Clone)]
pub struct ContentRoundCache {
    pub file_placements: BTreeMap<FileId, RemotePackPlacement>,
    pub confirmed_placements: HashSet<(ObjectName, RemotePackPlacement)>,
    pub absent_placements: HashSet<(ObjectName, RemotePackPlacement)>,
    pub absent_packs: HashSet<ObjectName>,
    pub present_packs: HashSet<ObjectName>,
    pub provider_confirmed_packs: HashSet<ObjectName>,
    pub provider_pending_packs: HashSet<ObjectName>,
    pub present: HashSet<([u8; 32], Option<RemotePackPlacement>)>,
    pub repair_catalogues: Option<BTreeMap<ObjectName, cipherfs::core::index::PackLocator>>,
}

/// Bounded content work, independent of metadata offers.
struct ContentPush<'c> {
    store_id: StoreId,
    locator_index: PackLocatorIndex,
    cache: &'c mut ContentRoundCache,
    unit_blocker: Option<&'static str>,
    unit_blocker_source: Option<SegmentRef>,
    // One confirmation pass has one fixed metadata cut. Exact signed source
    // identities have immutable delivery frontiers, shared by every unit in a pack.
    metadata_delivery_frontier: BTreeMap<DeviceId, u64>,
    confirmation_packs: BTreeSet<ObjectName>,
    uploaded_bytes: u64,
    restored_packs: u64,
    staged_lost_repair: bool,
    // Open packs were sealed for waiting confirmation; the next round uploads them.
    sealed_open_packs: bool,
    deferred: bool,
    // Durably put packs awaiting the batched confirmation commit.
    completed_uploads: Vec<cipherfs::core::PreparedRemotePack>,
}

pub struct VaultSyncEngine<'a> {
    vault: &'a Vault,
    store: crate::sync::maintenance::ProfiledStore<'a>,
    page_size: usize,
    remote_pack_barrier: bool,
    publication_barrier: bool,
    logical_limits: cipherfs::core::LogicalArtifactLimits,
    upload_policy: crate::sync::UploadBacklogPolicy,
    placement_updates: std::sync::Mutex<BTreeMap<FileId, RemotePackPlacement>>,
    creation_layout: Option<cipherfs::core::index::store_layout::StoreLayout>,
    // The confirmation profile is a property of the store and its options;
    // probing the provider once per engine keeps it off per-pack paths.
    scoped_confirmation: std::sync::OnceLock<bool>,
    // Descriptor, vault and store objects are immutable once uploaded.
    identity_confirmed: std::sync::OnceLock<()>,
}

mod checkpoint;
mod index_read;
mod index_write;
use cipherfs::core::vault::PAGE_RESEND_SCAN_SEGMENTS_COUNT;
pub(in crate::sync) use index_read::{IndexCache, IndexSource, RemoteIndex};
/// Configure a test's directory store on `vault`, as `store add` does. A store
/// that is not configured does not exist for the vault. For a configured store
/// the reclaimer setting, not the engine option, decides collection, so
/// `collects` makes this device its reclaimer; it never ends that.
#[cfg(test)]
pub(crate) fn configure_test_store(
    vault: &Vault,
    store: &crate::sync::DirectoryObjectStore,
    collects: bool,
) -> cipherfs::core::Result<StoreId> {
    let id = VaultSyncEngine::new(vault, store)
        .store_id()
        .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?;
    vault.add_store(cipherfs::core::storage::StoreConfig::new(
        id,
        cipherfs::core::storage::StoreLocation::Directory {
            path: store.root().to_path_buf(),
            cloud_folder: false,
        },
    ))?;
    if collects {
        vault.set_store_reclaimer(&id, Some(cipherfs::core::vault::StoreReclaimer::SameAccess))?;
    }
    Ok(id)
}
/// Configure any store a test syncs with, under a location nothing opens.
#[cfg(test)]
pub(crate) fn configure_any_test_store(
    vault: &Vault,
    store: &dyn ObjectStore,
    collects: bool,
) -> cipherfs::core::Result<StoreId> {
    let id = VaultSyncEngine::new(vault, store)
        .store_id()
        .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?;
    if !vault.stores()?.iter().any(|config| config.id == id) {
        vault.add_store(cipherfs::core::storage::StoreConfig::new(
            id,
            cipherfs::core::storage::StoreLocation::Directory {
                path: std::env::temp_dir()
                    .join("cipherfs-test-unopened-stores")
                    .join(id.to_string()),
                cloud_folder: false,
            },
        ))?;
    }
    if collects {
        vault.set_store_reclaimer(&id, Some(cipherfs::core::vault::StoreReclaimer::SameAccess))?;
    }
    Ok(id)
}

#[cfg(all(test, feature = "work-metrics"))]
#[path = "engine/content_confirmation_tests.rs"]
mod content_confirmation_tests;
#[cfg(test)]
#[path = "engine/finality_tests.rs"]
mod finality_tests;
#[cfg(test)]
#[path = "engine/reclaim_tests.rs"]
mod reclaim_tests;
#[cfg(test)]
#[path = "engine/seeded_history_tests.rs"]
mod seeded_history_tests;
#[cfg(test)]
#[path = "engine/staging_capacity_tests.rs"]
mod staging_capacity_tests;
#[cfg(all(test, feature = "work-metrics"))]
#[path = "engine/write_amplification_tests.rs"]
mod write_amplification_tests;
pub use checkpoint::{
    CheckpointAttestationReport, CheckpointDiscoveryReport, CheckpointPublishReport,
};

const MAX_ROUND_PASSES: usize = 64;
/// Packs whose slot publications share one batched commit (2 records each).
const PACK_PUBLICATION_BATCH_MAX_COUNT: usize = 256;

/// Fixed object family for logs; never a name, hash or path.
fn object_kind(name: &ObjectName) -> &'static str {
    match name {
        ObjectName::FormatNotice { .. } => "format_notice",
        ObjectName::Segment { .. } => "index_segment",
        ObjectName::SegmentContainer { .. } => "index_container",
        ObjectName::Pack { .. } => "pack",
        ObjectName::Recovery { .. } => "recovery",
        ObjectName::Checkpoint { .. } | ObjectName::CheckpointData { .. } => "checkpoint",
        ObjectName::AuditSegment { .. } => "audit_segment",
        ObjectName::Store(_) => "marker",
    }
}

impl<'a> VaultSyncEngine<'a> {
    /// Bind a vault to a store, using pages of 1000 names and the default
    /// logical artifact budgets.
    pub fn new(vault: &'a Vault, store: &'a dyn ObjectStore) -> Self {
        let logical_limits = cipherfs::core::LogicalArtifactLimits::default();
        Self {
            vault,
            store: crate::sync::maintenance::ProfiledStore::new(store),
            page_size: 1000,
            remote_pack_barrier: true,
            publication_barrier: false,
            logical_limits,
            upload_policy: crate::sync::UploadBacklogPolicy::default(),
            placement_updates: Default::default(),
            creation_layout: None,
            scoped_confirmation: Default::default(),
            identity_confirmed: Default::default(),
        }
    }

    /// Use this layout only if this device creates the store descriptor.
    pub fn with_creation_layout(
        mut self,
        layout: Option<cipherfs::core::index::store_layout::StoreLayout>,
    ) -> Self {
        self.creation_layout = layout;
        self
    }

    /// Bound written-but-unconfirmed uploads and set the stuck-object retry
    /// for stores that require provider upload confirmation.
    pub fn with_upload_backlog_policy(mut self, policy: crate::sync::UploadBacklogPolicy) -> Self {
        self.upload_policy = policy;
        self
    }

    /// Explicit calls flush remote tails; background rounds preserve their age window.
    pub fn with_remote_pack_barrier(mut self, enabled: bool) -> Self {
        self.remote_pack_barrier = enabled;
        self
    }

    /// A caller explicitly awaiting an exchange publishes its metadata tails.
    /// Ordinary rounds keep size and freshness boundaries.
    pub fn with_publication_barrier(mut self, enabled: bool) -> Self {
        self.publication_barrier = enabled;
        self
    }

    /// Enable native checkpoint bootstrap. Pending fenced jobs always resume.
    pub fn with_checkpoint_bootstrap(mut self, enabled: bool) -> Self {
        self.store.options.checkpoint_bootstrap_enabled = enabled;
        self
    }

    /// Set local runtime switches; the default is the Phase-A production profile.
    /// Unavailable mechanisms fail validation before transport I/O.
    pub fn with_maintenance_options(
        mut self,
        options: crate::sync::StoreMaintenanceOptions,
    ) -> Self {
        self.store.options = options;
        self
    }

    /// The effective local runtime profile, independent of signed permissions.
    pub fn maintenance_options(&self) -> crate::sync::StoreMaintenanceOptions {
        self.store.options
    }

    /// Use one local Core aggregate policy for checkpoints, authority and recovery.
    /// Immutable physical objects remain <=32MiB.
    pub fn with_logical_artifact_limits(
        mut self,
        limits: cipherfs::core::LogicalArtifactLimits,
    ) -> Self {
        self.logical_limits = limits;
        self
    }

    /// The store's identity, creating its vault and store markers if absent.
    pub fn store_id(&self) -> Result<StoreId, SyncEngineError> {
        self.identify()
    }

    fn list_all(&self, prefix: &str) -> ObjectStoreResult<Vec<String>> {
        let mut names = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let page = self.store.list(prefix, after.as_deref(), self.page_size)?;
            names.extend(page.entries.into_iter().map(|entry| entry.name));
            match page.next_after {
                Some(next) => after = Some(next),
                None => return Ok(names),
            }
        }
    }

    /// Check the store descriptor `cipherfs-store.json`, writing it into an
    /// empty store. A store with objects but no descriptor is not a CipherFS
    /// store and is refused before any other read or write.
    fn check_descriptor(&self, vault_id: VaultId) -> Result<(), SyncEngineError> {
        let existing = match self.store.read_descriptor() {
            Err(ObjectStoreError::Unsupported(_)) => return Ok(()),
            result => result?,
        };
        let bytes = match existing {
            Some(bytes) => bytes,
            None => {
                self.vault.require_enrollment_anchor()?;
                for namespace in crate::sync::object_store::OBJECT_NAMESPACES {
                    if !self.store.list(namespace, None, 1)?.entries.is_empty() {
                        return Err(cipherfs::core::Error::Corrupted(
                            "The store holds objects but no cipherfs-store.json".into(),
                        )
                        .into());
                    }
                }
                let descriptor =
                    StoreDescriptor::new(vault_id, self.creation_layout.unwrap_or_default())
                        .to_bytes();
                match self.store.create_descriptor(&descriptor)? {
                    PutResult::Created
                    | PutResult::AlreadyPresent
                    | PutResult::Deferred
                    | PutResult::Ignored => {}
                }
                // Read back the bytes that won the creation race, including on S3.
                self.store
                    .read_descriptor()?
                    .ok_or(ObjectStoreError::Transport(
                        "store descriptor vanished after creation",
                    ))?
            }
        };
        let descriptor = StoreDescriptor::parse(&bytes)?;
        if descriptor.vault_id != vault_id {
            return Err(SyncEngineError::ForeignStore);
        }
        Ok(())
    }

    /// Check the store's descriptor and read (or create) its store identity.
    fn identify(&self) -> Result<StoreId, SyncEngineError> {
        self.check_format_notices()?;
        self.store.options.validate()?;
        let vault_id = self.vault.vault_id()?;
        self.check_descriptor(vault_id)?;
        let mut stores: Vec<StoreId> = self
            .list_all("s/")?
            .iter()
            .filter_map(|name| match supported_object_name(name) {
                Some(ObjectName::Store(id)) => Some(id),
                _ => None,
            })
            .collect();
        stores.sort();
        if let Some(id) = stores.first() {
            return Ok(*id);
        }
        self.vault.require_enrollment_anchor()?;
        let id = StoreId::random();
        self.store
            .put(&ObjectName::Store(id), &mut std::io::empty())?;
        Ok(id)
    }

    /// Segment names in the store above `start` for each device, using
    /// cursor jumps over prefixes this device already shares.
    fn remote_single_segments(
        &self,
        start: &BTreeMap<DeviceId, u64>,
    ) -> ObjectStoreResult<BTreeMap<DeviceId, BTreeMap<u64, Vec<ObjectName>>>> {
        let mut remote: BTreeMap<DeviceId, BTreeMap<u64, Vec<ObjectName>>> = BTreeMap::new();
        let mut after: Option<String> = None;
        let mut jumped = BTreeSet::new();
        loop {
            let page = self
                .store
                .list(SEGMENT_PREFIX, after.as_deref(), self.page_size)?;
            let mut jump = None;
            for entry in &page.entries {
                let Some(name @ ObjectName::Segment { device, seq, .. }) =
                    supported_object_name(&entry.name)
                else {
                    continue;
                };
                let floor = start.get(&device).copied().unwrap_or(0);
                if seq <= floor {
                    if jumped.insert(device) {
                        jump = Some(ObjectName::segment_cursor_after(&device, floor));
                        break;
                    }
                    continue;
                }
                remote
                    .entry(device)
                    .or_default()
                    .entry(seq)
                    .or_default()
                    .push(name);
            }
            if let Some(cursor) = jump {
                after = Some(cursor);
                continue;
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => return Ok(remote),
            }
        }
    }

    fn local_seen(&self) -> Result<BTreeMap<DeviceId, u64>, SyncEngineError> {
        Ok(self
            .vault
            .local_frontier()?
            .into_iter()
            .map(|segment| (segment.device, segment.seq))
            .collect())
    }

    fn collect_confirmation_packs(&self, round: &ContentPush<'_>, report: &mut SyncReport) {
        for pack in &round.confirmation_packs {
            if report.confirmation_packs.len() < 1024 {
                report.confirmation_packs.insert(*pack);
            } else if !report.confirmation_packs.contains(pack) {
                report.content_confirmation.page_limited = true;
            }
        }
        report.content_confirmation.page_limited |= round.confirmation_packs.len() == 1024;
    }

    /// Check a bounded page of pack identities against one fixed metadata cut.
    /// Byte confirmation alone never authorizes eviction or a remote durability receipt.
    pub fn pack_confirmations(
        &self,
        packs: &[ObjectName],
    ) -> Result<Vec<PackConfirmation>, SyncEngineError> {
        if packs.len() > 1024 {
            return Err(cipherfs::core::Error::InvalidConfig(
                "Pack confirmation page exceeds 1024 identities".into(),
            )
            .into());
        }
        if packs.is_empty() {
            return Ok(Vec::new());
        }
        let store = self.store_id()?;
        let frontier = self
            .vault
            .confirmed_delivery_frontier(&self.vault.store_marks(&store)?)?;
        let dependencies = self.content_dependencies_uploaded(&store)?;
        // A global-only confirmation profile cannot prove a pack independently.
        let provider_confirmed = !self.store.requires_upload_confirmation()
            || self.uses_scoped_upload_confirmation()?
            || dependencies;
        let mut round_cache = ContentRoundCache::default();
        let mut round = self.content_round(store, &mut round_cache)?;
        packs
            .iter()
            .map(|pack| {
                let identity = pack.pack_id().ok_or_else(|| {
                    cipherfs::core::Error::InvalidConfig("Expected a pack identity".into())
                })?;
                let content_confirmed = provider_confirmed
                    && self.vault.store_has_pack(&store, pack)?
                    && self.pack_upload_confirmed(&mut round, pack)?;
                let publication = self.vault.pack_slot_publication(identity)?;
                let fully_confirmed = content_confirmed
                    && dependencies
                    && publication.is_some_and(|source| {
                        frontier.get(&source.device).copied().unwrap_or(0) >= source.seq
                    });
                Ok(PackConfirmation {
                    pack: *pack,
                    content_confirmed,
                    fully_confirmed,
                })
            })
            .collect()
    }

    /// Run one trusted background poll without turning a successful no-op into
    /// an audit event. Required-mode admission and real commit barriers are unchanged.
    pub fn synchronize_maintenance_poll(&self) -> Result<SyncReport, SyncEngineError> {
        use cipherfs::core::audit::{
            AuditCompletion, AuditCountAccuracy, AuditDeliveryState, AuditResult,
        };
        let attempt = self.vault.begin_audit_maintenance_poll()?;
        let result = attempt.context().run(|| self.synchronize());
        let idle = result.as_ref().is_ok_and(|report| {
            report.uploaded_segments == 0
                && report.uploaded_size_bytes == 0
                && report.uploaded_packs == 0
                && report.applied_segments == 0
                && report.pending_segments == 0
                && report.rejected_segments == 0
                && report.waiting_for_content_segments == 0
                && !report.position_published
                && !report.checkpoint_loaded
                && report.gc.deleted_packs == 0
                && report.gc.deleted_segments == 0
                && report.gc.repacked_packs == 0
                && report.gc.repaired_locators == 0
        });
        let finished = attempt.finish_maintenance_poll(
            AuditCompletion {
                result: if result.is_ok() {
                    AuditResult::Succeeded
                } else {
                    AuditResult::Failed
                },
                error_code: None,
                delivery_state: AuditDeliveryState::Unknown,
                input_bytes: None,
                output_bytes: None,
                result_count: None,
                count_accuracy: AuditCountAccuracy::Unknown,
            },
            idle,
        );
        match result {
            Ok(report) => {
                finished?;
                Ok(report)
            }
            Err(error) => Err(error),
        }
    }

    /// Verify one `c/` manifest from its two archives alone, reading its pages
    /// from this store.
    fn verify_archive_only_chain(
        &self,
        name: ObjectName,
        wire: &[u8],
    ) -> cipherfs::core::Result<Option<cipherfs::core::vault::ArchivedChain>> {
        let mut fetch = |object: ObjectName| match self.store.get(&object) {
            Ok(Fetch::Found(bytes)) if object.matches_payload(&bytes) => Ok(Some(bytes)),
            Ok(Fetch::Found(_)) => Err(cipherfs::core::Error::Corrupted(
                "Archive page object differs from its name".into(),
            )),
            Ok(Fetch::NotArrived) => Ok(None),
            Err(error) => Err(cipherfs::core::Error::Other(error.to_string())),
        };
        self.vault
            .verify_store_archive_only_chain(name, wire, &mut fetch)
    }

    /// Verify `c/` manifests via their `authority_archive_pages` and
    /// `anchor_archive_pages` alone (requiring no `catalogue_root`, `i/`, or
    /// `p/`), returning the highest-height verified Format-1 `ArchivedChain`.
    fn find_archive_only_chain(
        &self,
    ) -> Result<Option<cipherfs::core::vault::ArchivedChain>, SyncEngineError> {
        let mut best: Option<(u64, cipherfs::core::vault::ArchivedChain)> = None;
        let mut after = None;
        loop {
            let page = self.store.list("c/", after.as_deref(), self.page_size)?;
            for item in page.entries {
                let Some(name @ ObjectName::Checkpoint { .. }) = supported_object_name(&item.name)
                else {
                    continue;
                };
                let Fetch::Found(wire) = self.store.get(&name)? else {
                    continue;
                };
                if !name.matches_payload(&wire) {
                    continue;
                }
                match self.verify_archive_only_chain(name, &wire) {
                    Ok(Some(chain)) => {
                        let height = chain.head_height();
                        if best.as_ref().is_none_or(|(h, _)| height > *h) {
                            best = Some((height, chain));
                        }
                    }
                    Ok(None)
                    | Err(
                        cipherfs::core::Error::NotFound(_)
                        | cipherfs::core::Error::Corrupted(_)
                        | cipherfs::core::Error::Unsupported(_)
                        | cipherfs::core::Error::PermissionDenied(_),
                    ) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            let Some(next) = page.next_after else {
                break;
            };
            if after.as_ref().is_some_and(|old| old >= &next) {
                return Err(cipherfs::core::Error::Corrupted(
                    "Checkpoint manifest cursor did not advance".into(),
                )
                .into());
            }
            after = Some(next);
        }
        Ok(best.map(|(_, chain)| chain))
    }

    /// This entry point exists even on transports without descriptor support.
    /// Any `u/` notice above the highest verified Format-1 anchor (local anchor
    /// head and verified Format-1 remote checkpoint anchors), with a mismatched
    /// `candidate_hash`, pointing to a non-upgrade anchor, or from a signer
    /// outside `required_signers` is silently skipped so untrusted stores cannot
    /// DoS sync or deadlock format upgrades.
    pub(crate) fn check_format_notices(&self) -> Result<(), SyncEngineError> {
        let mut remote_head: Option<Option<[u8; 32]>> = None;
        let mut archive_only_chain: Option<Option<cipherfs::core::vault::ArchivedChain>> = None;
        let mut cursor = None;
        loop {
            let page = match self.store.list("u/", cursor.as_deref(), self.page_size) {
                Ok(page) => page,
                // Listing resolves names through the descriptor's layout, which
                // reports a descriptor it cannot read only as a bad
                // configuration. Refuse an unknown version, wire format or
                // encoding by its own error. The descriptor is read only here,
                // so an ordinary round reads it inside the topology exchange.
                Err(error @ ObjectStoreError::InvalidConfiguration(_)) => {
                    if let Ok(Some(bytes)) = self.store.read_descriptor() {
                        StoreDescriptor::parse(&bytes)?;
                    }
                    return Err(error.into());
                }
                Err(error) => return Err(error.into()),
            };
            for item in page.entries {
                let Some(name @ ObjectName::FormatNotice { .. }) =
                    supported_object_name(&item.name)
                else {
                    continue;
                };
                let Fetch::Found(bytes) = self.store.get(&name)? else {
                    continue;
                };
                if !name.matches_payload(&bytes) {
                    continue;
                }
                if self.vault.format_notice_needs_remote_anchor(&bytes)? {
                    let chain = match &archive_only_chain {
                        Some(cached) => cached.as_ref(),
                        None => {
                            let found = self.find_archive_only_chain()?;
                            archive_only_chain = Some(found);
                            archive_only_chain.as_ref().and_then(|c| c.as_ref())
                        }
                    };
                    if let Some(chain) = chain {
                        self.vault.check_store_notice_against_chain(&bytes, chain)?;
                    } else {
                        let head = match remote_head {
                            Some(cached) => cached,
                            None => {
                                // Fetch only an existing store's verified format-1 snapshot. Never initialize it here.
                                let ids = self.list_all("s/")?;
                                let found = if let [marker] = ids.as_slice()
                                    && let Some(ObjectName::Store(id)) =
                                        supported_object_name(marker)
                                {
                                    self.find_recovery_checkpoint(id)?.map(|(_, head)| head)
                                } else {
                                    None
                                };
                                remote_head = Some(found);
                                found
                            }
                        };
                        self.vault.check_store_notice(&bytes, head)?;
                    }
                } else {
                    self.vault.check_store_notice(&bytes, None)?;
                }
            }
            let Some(next) = page.next_after else {
                return Ok(());
            };
            if cursor.as_ref().is_some_and(|old| old >= &next) {
                return Err(cipherfs::core::Error::Corrupted(
                    "Format notice cursor did not advance".into(),
                )
                .into());
            }
            cursor = Some(next);
        }
    }

    /// Exchange segments with the store.
    pub fn synchronize(&self) -> Result<SyncReport, SyncEngineError> {
        self.synchronize_with_recovery_handoff(true)
    }

    pub(in crate::sync) fn synchronize_with_recovery_handoff(
        &self,
        finish_recovery_handoff: bool,
    ) -> Result<SyncReport, SyncEngineError> {
        // The stop ends new records, not the delivery of this device's own vote.
        let stop = match self.vault.check_publication_format() {
            Ok(()) => None,
            Err(stop @ cipherfs::core::Error::UnsupportedFormat { .. })
                if self.vault.own_upgrade_vote()?.is_some() =>
            {
                Some(stop)
            }
            Err(error) => return Err(error.into()),
        };
        if stop.is_none()
            && self.vault.enrollment_anchor_pending()?.is_none()
            && self.vault.return_in_progress()?
            && !self.vault.own_dormant()?
            && self.vault.abandoned_source_writes()?.is_empty()
        {
            self.check_format_notices()?;
            self.vault.publish_member_active()?;
        }
        // A placement and its publication belong to the same topology. Native
        // maintenance waits for this complete round, without fencing Core writes.
        let volume_store_id = self.store.volume_store_id();
        let _topology = match volume_store_id {
            Some(id) => Some(crate::sync::volumes::topology::exchange(
                self.vault.vault_id()?,
                id,
                || self.store.is_closed(),
            )?),
            None => None,
        };
        // Snapshot local choices under the same topology lease as the round.
        let configs = self.vault.stores()?;
        let implicit_placement = configs.iter().any(|config| {
            Some(config.id) == volume_store_id && config.location.has_sole_write_volume()
        });
        let reclaimers = configs
            .into_iter()
            .map(|config| Ok((config.id, self.vault.store_reclaimer(&config.id)?)))
            .collect::<cipherfs::core::Result<BTreeMap<_, _>>>()?;
        // An invocation owns its placement batch, including concurrent calls
        // made through the same engine. The profiled transport remains scoped.
        let mut round = VaultSyncEngine {
            vault: self.vault,
            store: crate::sync::maintenance::ProfiledStore::new(self.store.inner()),
            page_size: self.page_size,
            remote_pack_barrier: self.remote_pack_barrier,
            publication_barrier: self.publication_barrier,
            logical_limits: self.logical_limits,
            upload_policy: self.upload_policy,
            placement_updates: Default::default(),
            creation_layout: self.creation_layout,
            scoped_confirmation: Default::default(),
            identity_confirmed: Default::default(),
        };
        round.store.options = self.store.options;
        let result = match stop {
            Some(stop) => round
                .deliver_own_upgrade_vote()
                .and_then(|()| Err(stop.into())),
            None => round.synchronize_round(&reclaimers, finish_recovery_handoff),
        };
        let placements = round
            .placement_updates
            .into_inner()
            .map_err(|_| cipherfs::core::Error::Aborted)?
            .into_iter()
            .collect::<Vec<_>>();
        let saved = if implicit_placement {
            Ok(0)
        } else {
            self.vault.set_volume_placements(&placements)
        };
        let report = result?;
        saved?;
        Ok(report)
    }

    /// Upload this device's own log through the segment with its vote for the
    /// admitted upgrade, and nothing later: the other signers may still wait for it.
    fn deliver_own_upgrade_vote(&self) -> Result<(), SyncEngineError> {
        let Some((own, through)) = self.vault.own_upgrade_vote()? else {
            return Ok(());
        };
        self.store.options.validate()?;
        self.store.limits().validate()?;
        self.store.refresh_volume_topology()?;
        self.check_format_notices()?;
        if self.list_all("s/")?.is_empty() {
            // Identifying an empty store would start a Format-1 store after the stop.
            return Ok(());
        }
        let store_id = self.identify()?;
        let start = self.vault.store_marks(&store_id)?;
        if start.get(&own).is_some_and(|mark| *mark >= through) {
            return Ok(());
        }
        self.refresh_upload_backlog(&store_id)?;
        let remote = self.remote_segments(&store_id, &start, &mut IndexCache::default())?;
        let through = BTreeMap::from([(own, through)]);
        let mut report = SyncReport::default();
        let marks = self.offer_metadata(&store_id, &through, &start, &remote, &mut report)?;
        self.vault.set_store_marks(&store_id, &marks)?;
        Ok(())
    }

    fn synchronize_round(
        &mut self,
        reclaimers: &std::collections::BTreeMap<
            StoreId,
            Option<cipherfs::core::vault::StoreReclaimer>,
        >,
        finish_recovery_handoff: bool,
    ) -> Result<SyncReport, SyncEngineError> {
        self.store.options.validate()?;
        self.store.limits().validate()?;
        self.store.refresh_volume_topology()?;
        let waiting_for_enrollment = self.vault.enrollment_anchor_pending()?.is_some();
        let store_id = self.identify()?;
        let configured_reclaimer = reclaimers.get(&store_id);
        let gc_enabled = configured_reclaimer.map_or(
            cfg!(test) && self.store.options.garbage_collection_enabled,
            Option::is_some,
        );
        self.store.options.garbage_collection_enabled = gc_enabled;
        let reclaimer_reference = match configured_reclaimer {
            Some(Some(cipherfs::core::vault::StoreReclaimer::Credential(reference))) => {
                Some(reference)
            }
            _ => None,
        };
        if let Some(ids) = self.store.online_volume_ids()? {
            self.vault
                .remember_volume_paths(store_id, &self.store.online_volume_paths()?)?;
            let members = RemotePackPlacement::new(store_id, ids)?;
            let previous = self.vault.volume_online_members(store_id)?;
            if previous.as_ref() != Some(&members) {
                self.store.reconcile_volume_metadata()?;
                // Only a known member that left can strand content. A disk that
                // is added or returns, or a first recorded set (a fresh group or
                // an in-place conversion of the same directory), leaves every
                // existing replica in place.
                let shrank = previous.is_some_and(|previous| {
                    previous
                        .volume_ids
                        .iter()
                        .any(|id| !members.volume_ids.contains(id))
                });
                if shrank {
                    self.vault.invalidate_volume_content(&members)?;
                } else {
                    self.vault.remember_volume_online_members(&members)?;
                }
            }
        }
        let mut report = SyncReport::default();
        // Resume a persisted native writer fence before any ordinary writer.
        let dormant = self.vault.own_dormant()?;
        let recovering = self.vault.store_recovery_handoff_pending()?;
        let stopped = !self.vault.abandoned_source_writes()?.is_empty();
        let receive_only = dormant || stopped || waiting_for_enrollment || recovering;
        if (self.vault.selected_recovery_checkpoint_store()?.is_some()
            || (recovering && !dormant && !stopped))
            && self
                .recover_archived_checkpoint(store_id, &mut report)
                .inspect_err(
                    |error| tracing::warn!(phase = "archived_checkpoint_bootstrap", %error),
                )?
        {
            return Ok(report);
        }
        let marks = self.vault.store_marks(&store_id)?;
        let local = self.local_seen()?;
        let mut start = BTreeMap::new();
        for (device, seq) in &local {
            start.insert(*device, (*seq).min(marks.get(device).copied().unwrap_or(0)));
        }
        let mut index_cache = IndexCache::default();
        let remote = self.remote_segments(&store_id, &start, &mut index_cache)?;
        if !waiting_for_enrollment && !recovering {
            for (author, positions) in &remote {
                let seen = local.get(author).copied().unwrap_or(0);
                if positions
                    .last_key_value()
                    .is_some_and(|(seq, _)| *seq > seen)
                    && (self.vault.closed_member_position(*author)?.is_some()
                        || self.vault.is_revoked_position(author, u64::MAX)?)
                    && self.vault.finality_head()?.is_some()
                {
                    let mut paths = BTreeMap::new();
                    self.collect_recovery_paths(store_id, &mut paths)?;
                    for identity in paths.into_keys() {
                        self.vault.check_disjoint_archived_fork(identity)?;
                    }
                    let mut manifests = Vec::new();
                    for path in self.list_all("c/")? {
                        let Some(
                            name @ ObjectName::Checkpoint {
                                publisher, hash, ..
                            },
                        ) = supported_object_name(&path)
                        else {
                            continue;
                        };
                        if publisher != *author {
                            continue;
                        }
                        let Fetch::Found(bytes) = self.store.get(&name)? else {
                            continue;
                        };
                        if name.matches_payload(&bytes)
                            && let Ok(header) = cipherfs::core::index::checkpoint_manifest::verify_manifest_signature(
                                &bytes, Default::default(),
                            )
                            && header.publisher == publisher
                        {
                            manifests.push((publisher, header.key_epoch, hash));
                        }
                    }
                    if !manifests.is_empty() {
                        for (&seq, location) in positions.range(seen.saturating_add(1)..) {
                            if let Fetch::Found(wire) =
                                self.fetch_index_segment(location, author, seq, &mut index_cache)?
                            {
                                self.vault.check_competing_revocation(&wire, &manifests)?;
                            }
                        }
                    }
                }
            }
            let gaps: Vec<_> = remote
                .iter()
                .filter_map(|(author, positions)| {
                    let next = local.get(author).copied().unwrap_or(0).saturating_add(1);
                    let (&first, _) = positions.range(next..).next()?;
                    (first > next).then(|| (*author, first - 1))
                })
                .collect();
            if !gaps.is_empty()
                && let Some((_, identity)) = self.find_recovery_checkpoint(store_id)?
                && self
                    .vault
                    .select_staged_catch_up_checkpoint(identity, store_id, &gaps)?
                    .is_some()
            {
                self.recover_archived_checkpoint(store_id, &mut report)?;
                return Ok(report);
            }
        }
        // A paired device may already have staged and explicitly reserved its
        // sponsor's verified anchor. Materialize that exact archive before
        // pulling ordinary sources whose base is still pending.
        let resume_pairing = if waiting_for_enrollment
            && !dormant
            && !stopped
            && !recovering
            && let Some(name) = self.vault.store_checkpoint_bootstrap(store_id)?
        {
            self.vault.enrollment_checkpoint_archive_matches(name)?
        } else {
            false
        };
        if (!receive_only || resume_pairing)
            && self.native_checkpoint_bootstrap(store_id, &mut report)?
        {
            return Ok(report);
        }
        let mut failure = self.pull(&remote, &mut index_cache, &mut report, recovering)?;
        // Advance and verify the Format-1 anchor chain from pulled i/ and c/ as
        // far as the store allows, BEFORE checking u/ format stop notices and
        // BEFORE publishing any new local segments (FORMAT.md §6.5, §10). An
        // admitted anchor can release the segments that carry the next one.
        let mut admitted = false;
        loop {
            let head = self.vault.finality_head()?;
            let progressed = match self.auto_verify_remote_finality_checkpoint() {
                Ok(progressed) => progressed,
                Err(error) => {
                    tracing::warn!(
                        error_code = "finality_remote_checkpoint_verification_failed",
                        error = %error,
                        "Finality checkpoint verification will retry on a later round"
                    );
                    false
                }
            };
            if let Err(error) = self.vault.admit_available_finality_candidates() {
                tracing::warn!(
                    error_code = "finality_admission_failed",
                    error = %error,
                    "Finality candidate admission will retry on a later round"
                );
            }
            if self.vault.finality_head()? != head {
                admitted = true;
                failure = self.pull(&remote, &mut index_cache, &mut report, recovering)?;
            } else if !progressed {
                break;
            }
        }
        self.fetch_missing_dormancy_sources()?;
        self.check_format_notices()?;
        self.vault.check_publication_format()?;
        if receive_only {
            for position in self.vault.pending_early_dormancy_witnesses()? {
                self.observe_blocked_store_position(position)?;
            }
        }
        if waiting_for_enrollment {
            return match failure {
                Some(error) => Err(error.into()),
                None => Ok(report),
            };
        }
        // A device that starts writing without having signed fences the open
        // candidates of the log first; its head must not be behind the log.
        let mut handoff = self.vault.open_candidate_handoff_pending()?;
        if handoff
            && (!recovering || finish_recovery_handoff)
            && self.vault.hand_over_open_candidates()?
            && failure.is_none()
            && report.pending_segments == 0
        {
            self.vault.finish_open_candidate_handoff()?;
            handoff = false;
        }
        // A fence waits for the pages of an accepted plan. They are fetched
        // before anything is published, and while one is missing this device
        // only receives.
        if let Err(error) = self.fetch_plan_pages() {
            tracing::warn!(
                error_code = "finality_plan_pages_failed", error = %error,
                "Plan pages will be fetched again on a later round"
            );
        }
        let fenced = self.vault.resolve_pending_reclamation_fences()? != 0 || handoff;
        // A completion that counts: this device forgets the packs it names.
        if let Err(error) = self.vault.settle_reclamation_completions() {
            tracing::warn!(
                error_code = "reclamation_settlement_failed", error = %error,
                "Completed reclamation plans will be settled on a later round"
            );
        }
        if dormant
            || stopped
            || fenced
            || self.vault.own_dormant()?
            || !self.vault.abandoned_source_writes()?.is_empty()
        {
            if let Err(error) = self.auto_verify_remote_finality_checkpoint() {
                tracing::warn!(error_code = "finality_remote_checkpoint_verification_failed", error = %error, "Finality checkpoint verification will retry on a later round");
            }
            if recovering {
                self.vault.admit_available_finality_candidates()?;
                return match failure {
                    Some(error) => Err(error.into()),
                    None => Ok(report),
                };
            }
            self.vault.vote_available_finality_candidates()?;
            if self.vault.abandoned_source_return_ready()?
                || (self.vault.abandoned_source_writes()?.is_empty()
                    && self.vault.return_in_progress()?)
            {
                match self.vault.publish_member_active() {
                    Ok(_) | Err(cipherfs::core::Error::Unsupported(_)) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            return match failure {
                Some(error) => Err(error.into()),
                None => Ok(report),
            };
        }
        if !index_cache.invalid.is_empty() {
            let invalid = std::mem::take(&mut index_cache.invalid);
            self.backlog(&store_id, |backlog| {
                backlog.invalid_index_containers.extend(invalid)
            })?;
        }
        if self.store.options.recovery_notice_management_enabled {
            self.vault.maintain_recovery_claims()?;
        }
        if !self.vault.is_member(&self.vault.device_id()?)? {
            return match failure {
                Some(error @ cipherfs::core::Error::UnsupportedFormat { .. }) => Err(error.into()),
                _ => Ok(report),
            };
        }
        if !self.vault.has_epoch_key(self.vault.current_epoch()?)? {
            return match failure {
                Some(error @ cipherfs::core::Error::UnsupportedFormat { .. }) => Err(error.into()),
                _ => Ok(report),
            };
        }
        if !receive_only {
            if self.publication_barrier {
                self.vault.flush_pending_records()?;
            } else {
                self.vault
                    .publish_pending_if_due(&self.vault.write_options()?.publisher)?;
            }
        }
        // Page re-sends this round's admission could not make are retried by the next
        // round; new authority records must not end this one before it uploads.
        let resend_failed = admitted && self.vault.manifest_resend_due()?;
        if failure.is_none() && report.pending_segments == 0 && !resend_failed {
            self.vault.ratify_recovery_devices_after_sync()?;
            self.vault.rotate_epoch_if_due()?;
            self.vault.repair_member_epoch_keys()?;
        }
        // Imported historical conflicts must be checked before local retirement
        // maintenance can release bodies in this synchronization round.
        if let Err(error) = self.auto_verify_remote_finality_checkpoint() {
            tracing::warn!(
                error_code = "finality_remote_checkpoint_verification_failed",
                error = %error,
                "Finality checkpoint verification will retry on a later round"
            );
        }
        if !self.vault.abandoned_source_writes()?.is_empty() {
            return Ok(report);
        }
        // The maintenance entry point checks historical conflicts before it
        // can release content, including when invoked outside synchronization.
        match self.vault.maintain_retirements() {
            Ok(_) => {}
            Err(cipherfs::core::Error::Locked(message))
                if message == "Historical anchor verification pending" => {}
            Err(error) => return Err(error.into()),
        }
        if self.vault.own_dormant()? {
            return match failure {
                Some(error) => Err(error.into()),
                None => Ok(report),
            };
        }
        let recovery_envelope = if self.store.carries_content() {
            match self.vault.recovery_publication(self.logical_limits) {
                Ok(envelope) => envelope,
                Err(error @ cipherfs::core::Error::BudgetExceeded(_)) => {
                    return Err(error.into());
                }
                Err(error) => {
                    tracing::warn!(error = %error, "Failed to build recovery envelope; continuing round");
                    report.recovery_proof_deferred = true;
                    None
                }
            }
        } else {
            None
        };
        if let Some(publication) = &recovery_envelope {
            let maximum = self.store.limits().validate()?.max_object_size_bytes;
            if publication.bytes.len() as u64 > maximum {
                return Err(ObjectStoreError::ObjectTooLarge {
                    max_object_size_bytes: maximum,
                }
                .into());
            }
        }
        let mut round_cache = ContentRoundCache::default();
        self.push(&store_id, &start, &remote, &mut round_cache, &mut report)?;
        let position_marks = self.publish_position(&store_id, &remote, &mut report)?;
        if self.store.carries_content() {
            self.advance_store_content_with_cache(
                &store_id,
                Some(&position_marks),
                &mut round_cache,
                &mut report,
            )?;
        } else {
            self.vault.set_store_marks(&store_id, &position_marks)?;
        }
        let recovery_ready = match &recovery_envelope {
            Some(publication) => self
                .vault
                .store_has_recovery_authority(&store_id, publication)?,
            None => true,
        };
        if !recovery_ready {
            report.recovery_proof_deferred = true;
        } else if let Some(envelope) = recovery_envelope {
            match publish_stored_artifact(
                &self.store,
                envelope.name,
                &envelope.bytes,
                self.logical_limits,
            ) {
                Ok(publication) => {
                    report.recovery_proof_deferred = publication.result == PutResult::Deferred;
                    report.uploaded_size_bytes = report
                        .uploaded_size_bytes
                        .checked_add(publication.uploaded_size_bytes)
                        .ok_or(ObjectStoreError::Transport(
                            "synchronization byte count overflow",
                        ))?;
                }
                Err(StoredArtifactError::Store(
                    error @ ObjectStoreError::ObjectTooLarge { .. },
                )) => return Err(error.into()),
                Err(StoredArtifactError::LimitExceeded) => {
                    return Err(ObjectStoreError::Unsupported(
                        "recovery envelope exceeds the local artifact limit",
                    )
                    .into());
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Failed to publish recovery envelope; continuing round");
                    report.recovery_proof_deferred = true;
                }
            }
        }
        if let Some(error) = failure {
            return Err(SyncEngineError::Core(error));
        }
        if gc_enabled && report.pending_segments == 0 && report.waiting_for_content_segments == 0 {
            report.gc = crate::sync::gc::collect_store_with_policies(
                self.vault,
                &self.store,
                store_id,
                self.logical_limits,
                reclaimer_reference,
            )?;
        } else {
            report.gc.deferred = true;
            report.gc.staging_at_reserve = gc_enabled && self.vault.staging_at_reserve()?;
        }
        report.audit = if self.store.options.audit_publication_enabled {
            match crate::sync::audit::publish_audit_objects(self.vault, &self.store, store_id) {
                Ok(report) => report,
                Err(_error) => {
                    tracing::warn!(
                        error_code = "audit_publication_failed",
                        "Audit ciphertext publication remains pending"
                    );
                    crate::sync::audit::AuditPublishReport {
                        failed: true,
                        deferred: true,
                        ..Default::default()
                    }
                }
            }
        } else {
            crate::sync::audit::AuditPublishReport {
                deferred: true,
                ..Default::default()
            }
        };
        let packs = report
            .confirmation_packs
            .iter()
            .copied()
            .collect::<Vec<_>>();
        for state in self.pack_confirmations(&packs)? {
            let size_bytes = state
                .pack
                .expected_content()
                .map_or(0, |(_, size_bytes)| size_bytes);
            let progress = &mut report.content_confirmation;
            progress.checked_pack_count += 1;
            if state.content_confirmed {
                progress.content_confirmed_pack_count += 1;
                progress.content_confirmed_size_bytes += size_bytes;
                if state.fully_confirmed {
                    progress.fully_confirmed_pack_count += 1;
                    progress.fully_confirmed_size_bytes += size_bytes;
                } else {
                    progress.metadata_pending_size_bytes += size_bytes;
                }
            }
        }
        for position in self.vault.local_frontier()? {
            if remote
                .get(&position.device)
                .is_some_and(|sources| sources.contains_key(&position.seq.saturating_add(1)))
            {
                self.observe_blocked_store_position(position)?;
            }
        }
        match self.vault.declare_overdue_finality_members(
            self.store.options.checkpoint_min_new_segments_count,
            self.store.options.finality_application_profile_enabled,
        ) {
            Ok(devices) => report.dormant_declared_devices = devices,
            Err(error) => tracing::warn!(
                error_code = "finality_auto_dormancy_failed", error = %error,
                "Automatic dormancy declaration will retry on a later round"
            ),
        }
        self.fetch_missing_dormancy_sources()?;
        if failure.is_none() && report.pending_segments == 0 {
            self.auto_publish_checkpoint(store_id, &mut report);
            if let Err(error) = self.auto_verify_finality_checkpoint() {
                tracing::warn!(
                    error_code = "finality_checkpoint_verification_failed",
                    error = %error,
                    "Finality checkpoint verification will retry on a later round"
                );
            }
        }
        if let Err(error) = self.fetch_plan_pages() {
            tracing::warn!(
                error_code = "finality_plan_pages_failed", error = %error,
                "Plan pages will be fetched again on a later round"
            );
        }
        if self.store.options.checkpoint_publication_enabled
            && failure.is_none()
            && report.pending_segments == 0
        {
            let proposal = (|| -> Result<(), SyncEngineError> {
                let Some(publication) = self.vault.latest_checkpoint_publication()? else {
                    return Ok(());
                };
                let manifest = match self.vault.prepared_checkpoint_manifest(publication) {
                    Ok(manifest) => manifest,
                    Err(cipherfs::core::Error::NotFound(_)) => return Ok(()),
                    Err(error) => return Err(error.into()),
                };
                self.vault.propose_default_finality_candidate_with_options(
                    manifest.name(),
                    self.store.options.checkpoint_min_new_segments_count,
                    self.store.options.finality_application_profile_enabled,
                )?;
                Ok(())
            })();
            if let Err(error) = proposal {
                tracing::warn!(
                    error_code = "finality_auto_proposal_failed",
                    error = %error,
                    "Automatic finality proposal will retry on a later round"
                );
            }
        }
        // Resume an interrupted publication of inline anchor-state pages for both
        // open candidates and the admitted head (so a newly connected or lagging
        // store receives every retention page required for anchored reclamation).
        // The provider backlog still probes and recreates pending writes.
        // This process-local hint never advances a durability frontier.
        let retention_targets: Vec<_> = if self.store.options.checkpoint_publication_enabled {
            self.vault
                .finality_candidates()?
                .into_iter()
                .chain(self.vault.finality_head()?)
                .collect()
        } else {
            Vec::new()
        };
        'candidate: for candidate in retention_targets {
            self.backlog(&store_id, |state| {
                if state.retention_base != Some(candidate.previous_anchor) {
                    state.retention_written.clear();
                    state.retention_base = Some(candidate.previous_anchor);
                }
            })?;
            let encoded = candidate.canonical_bytes()?;
            let pages = match self.vault.finality_retention_page_names(&encoded) {
                Ok(pages) => pages,
                Err(error) => {
                    Vault::pass_over_candidate(candidate.hash()?, error)?;
                    continue;
                }
            };
            for page in pages {
                if self.backlog(&store_id, |state| state.retention_written.contains(&page))? {
                    continue;
                }
                let Some(bytes) = self.vault.finality_retention_page(page)? else {
                    continue 'candidate;
                };
                let result = self.store.put(&page, &mut bytes.as_slice())?;
                if result == PutResult::Deferred {
                    continue 'candidate;
                }
                self.record_upload(&store_id, page, result == PutResult::Created)?;
                if matches!(result, PutResult::Created | PutResult::AlreadyPresent) {
                    self.backlog(&store_id, |state| state.retention_written.insert(page))?;
                }
            }
        }
        // Plan pages come from the store like the retained root, before voting.
        for candidate in self.vault.finality_candidates()? {
            let encoded = candidate.canonical_bytes()?;
            let prepared = self
                .fetch_finality_plan_pages(&encoded)
                .and_then(|()| self.verify_finality_survivors(&store_id, &encoded));
            match prepared {
                Err(SyncEngineError::Core(error)) => {
                    Vault::pass_over_candidate(candidate.hash()?, error)?
                }
                other => other?,
            }
        }
        if let Err(error) = self.vault.vote_available_finality_candidates() {
            tracing::warn!(
                error_code = "finality_auto_vote_failed",
                error = %error,
                "Automatic finality voting will retry on a later round"
            );
        }
        // The vote may have completed the upgrade: no ordinary round follows.
        if let Err(error) = self.deliver_own_upgrade_vote() {
            tracing::warn!(
                error_code = "finality_upgrade_vote_delivery_failed",
                error = %error,
                "The vote for the format upgrade will be uploaded on a later round"
            );
        }
        match self.vault.clear_finality_conflict_check_if_clean() {
            Ok(()) => {}
            Err(cipherfs::core::Error::Locked(_)) => {}
            Err(error) => return Err(error.into()),
        }
        report.store_index_frontier = self.vault.store_marks(&store_id)?;
        report.store_content_frontier = self.vault.store_content_marks(&store_id)?;
        if self.store.requires_upload_confirmation() {
            report.upload_backlog = self.backlog(&store_id, |backlog| {
                backlog.summary(std::time::Instant::now())
            })?;
        }
        Ok(report)
    }

    fn fetch_missing_dormancy_sources(&self) -> Result<(), SyncEngineError> {
        let missing = self.vault.missing_dormancy_source_positions()?;
        for position in missing {
            let originals = if self.store.index_layout()
                == crate::sync::object_store::IndexLayout::Containers
            {
                self.container_originals(&position.device, position.seq, Some(position.hash))?
            } else {
                self.store_checkpoint_original(position.device, position.seq, Some(position.hash))?
                    .into_iter()
                    .collect()
            };
            for bytes in &originals {
                if cipherfs::core::index::segment::segment_hash(bytes) == position.hash {
                    self.vault.retain_dormancy_source_original(bytes)?;
                    break;
                }
            }
        }
        Ok(())
    }

    fn observe_blocked_store_position(
        &self,
        position: cipherfs::core::index::SegmentRef,
    ) -> Result<(), SyncEngineError> {
        self.vault
            .observe_blocked_store_position(position, &mut |author, sequence, hash| {
                let originals = if self.store.index_layout()
                    == crate::sync::object_store::IndexLayout::Containers
                {
                    self.container_originals(&author, sequence, hash)
                } else {
                    self.store_checkpoint_original(author, sequence, hash)
                        .map(|found| found.into_iter().collect())
                };
                originals.map_err(|error| cipherfs::core::Error::Other(error.to_string()))
            })?;
        Ok(())
    }

    /// Import listed segments in chain order, retrying deferred devices
    /// while any device makes progress. Returns the first authenticated format or corruption error.
    fn pull(
        &self,
        remote: &RemoteIndex,
        cache: &mut IndexCache,
        report: &mut SyncReport,
        recovering: bool,
    ) -> Result<Option<cipherfs::core::Error>, SyncEngineError> {
        let mut blocked = BTreeSet::new();
        let mut format_blocks = BTreeMap::new();
        let mut failure = None;
        let mut corruption_seen = false;
        let mut discovery_attempted = false;
        let mut ignored_closed = BTreeSet::new();
        let mut rejected_authors = BTreeSet::new();
        let mut reconsidered_held = false;
        let mut known_held = BTreeSet::new();
        for _ in 0..MAX_ROUND_PASSES {
            let seen = self.local_seen()?;
            let mut progress = false;
            let mut key_gap = false;
            let mut held_seen = false;
            let mut held_authors = BTreeSet::new();
            let mut deferred_seen = false;
            for (device, segments) in remote {
                if blocked.contains(device) {
                    continue;
                }
                let have = seen.get(device).copied().unwrap_or(0);
                if let Some((seq, _)) = segments.range(have + 1..).next() {
                    match self.vault.check_format_block(device, *seq) {
                        Ok(()) => {}
                        Err(error @ cipherfs::core::Error::UnsupportedFormat { .. }) => {
                            failure.get_or_insert(error);
                            format_blocks.insert(*device, *seq);
                            blocked.insert(*device);
                            continue;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                if segments
                    .range(have + 1..)
                    .next()
                    .is_some_and(|(seq, _)| *seq != have + 1)
                {
                    if self
                        .vault
                        .closed_member_position(*device)?
                        .is_some_and(|closed| have == closed.seq)
                    {
                        ignored_closed.insert(*device);
                    }
                    // A gap: an earlier segment has not arrived; do not fetch.
                    continue;
                }
                for (seq, source) in segments.range(have + 1..) {
                    let alternatives = match source {
                        IndexSource::Alternatives(sources) => sources.as_slice(),
                        _ => std::slice::from_ref(source),
                    };
                    let mut ignored = false;
                    let mut handled = false;
                    let mut stop = false;
                    let mut deferred = false;
                    for source in alternatives {
                        let bytes = match self.fetch_index_segment(source, device, *seq, cache)? {
                            Fetch::Found(bytes) => bytes,
                            Fetch::NotArrived => {
                                blocked.insert(*device);
                                handled = true;
                                break;
                            }
                        };
                        let mut outcome = self
                            .vault
                            .import_segment_with_limits(&bytes, self.logical_limits);
                        if matches!(&outcome, Err(cipherfs::core::Error::Locked(message))
                            if message == "Early dormancy store evidence is unavailable")
                        {
                            for position in self.vault.early_dormancy_witnesses(&bytes)? {
                                self.observe_blocked_store_position(position)?;
                            }
                            outcome = self
                                .vault
                                .import_segment_with_limits(&bytes, self.logical_limits);
                            if matches!(&outcome, Err(cipherfs::core::Error::Locked(message))
                                if message == "Early dormancy store evidence is unavailable")
                            {
                                deferred_seen = true;
                                deferred = true;
                                continue;
                            }
                        }
                        if matches!(&outcome, Err(cipherfs::core::Error::NotFound(_)))
                            && self.fetch_pending_manifest_anchor(&bytes)?
                        {
                            outcome = self
                                .vault
                                .import_segment_with_limits(&bytes, self.logical_limits);
                        }
                        if matches!(&outcome, Err(cipherfs::core::Error::NotFound(_))) {
                            // A version names a page whose carrying segments
                            // an anchor compacted away; its author re-sends the
                            // page in a later segment. Offer the next pass of
                            // the resumable scan, from where the last one
                            // stopped, with any foreign originals its carriers
                            // reference that this device does not hold.
                            for _ in 0..2 {
                                let start = self.vault.resend_scan_start(&bytes)?;
                                let mut later = Vec::new();
                                for (next, source) in segments
                                    .range(start..)
                                    .take(PAGE_RESEND_SCAN_SEGMENTS_COUNT)
                                {
                                    let alternatives = match source {
                                        IndexSource::Alternatives(sources) => sources.as_slice(),
                                        _ => std::slice::from_ref(source),
                                    };
                                    for source in alternatives {
                                        if let Fetch::Found(bytes) =
                                            self.fetch_index_segment(source, device, *next, cache)?
                                        {
                                            later.push(bytes);
                                            break;
                                        }
                                    }
                                }
                                let blockers = self.vault.resend_scan_blockers(&bytes)?;
                                let mut witnesses = Vec::new();
                                for blocker in &blockers {
                                    let Some(source) = remote
                                        .get(&blocker.device)
                                        .and_then(|sources| sources.get(&blocker.seq))
                                    else {
                                        continue;
                                    };
                                    let alternatives = match source {
                                        IndexSource::Alternatives(sources) => sources.as_slice(),
                                        _ => std::slice::from_ref(source),
                                    };
                                    for source in alternatives {
                                        if let Fetch::Found(bytes) = self.fetch_index_segment(
                                            source,
                                            &blocker.device,
                                            blocker.seq,
                                            cache,
                                        )? {
                                            witnesses.push(bytes);
                                            break;
                                        }
                                    }
                                }
                                if later.is_empty() && witnesses.is_empty() {
                                    break;
                                }
                                outcome = self.vault.import_segment_resuming(
                                    &bytes,
                                    &later,
                                    &witnesses,
                                    self.logical_limits,
                                );
                                // A second attempt in this round only offers
                                // originals newly found to hold the scan back.
                                if !matches!(&outcome, Err(cipherfs::core::Error::NotFound(_)))
                                    || self.vault.resend_scan_blockers(&bytes)? == blockers
                                {
                                    break;
                                }
                            }
                            if matches!(&outcome, Err(cipherfs::core::Error::NotFound(_))) {
                                // The page has not arrived yet: the version
                                // stays unresolved and the author waits.
                                tracing::warn!(%device, seq, error_code = "manifest_page_pending", "A store segment names a manifest page that has not arrived");
                                blocked.insert(*device);
                                handled = true;
                                break;
                            }
                        }
                        match outcome {
                            Ok(ImportOutcome::Imported) => {
                                ignored_closed.remove(device);
                                report.applied_segments += 1;
                                progress = true;
                                handled = true;
                            }
                            Ok(ImportOutcome::Duplicate) => {
                                report.duplicate_segments += 1;
                                handled = true;
                            }
                            Ok(ImportOutcome::Deferred { missing }) => {
                                // A remote segment deferred solely for a future clock
                                // (> max(local_now, anchor_head) + 300_000 ms) isolates
                                // only that author for this round without stalling peer
                                // ratification, epoch rotation, GC, or cold recovery.
                                if missing.is_empty()
                                    && self.vault.is_future_clock_segment(&bytes)?
                                {
                                    tracing::warn!(
                                        %device,
                                        seq,
                                        error_code = "future_clock_segment_deferred",
                                        "Deferring unanchored remote segment beyond signing clock tolerance"
                                    );
                                    ignored = true;
                                    continue;
                                }
                                // Re-offer held sources with this exact signed successor.
                                // The proof is scoped to this offer, never retained as a hold.
                                let now = self.local_seen()?;
                                for author in &known_held {
                                    let Some(sources) = remote.get(author) else {
                                        continue;
                                    };
                                    let next =
                                        now.get(author).copied().unwrap_or(0).saturating_add(1);
                                    let Some(source) = sources.get(&next) else {
                                        continue;
                                    };
                                    let alternatives = match source {
                                        IndexSource::Alternatives(sources) => sources.as_slice(),
                                        _ => std::slice::from_ref(source),
                                    };
                                    for source in alternatives {
                                        let Fetch::Found(held) =
                                            self.fetch_index_segment(source, author, next, cache)?
                                        else {
                                            continue;
                                        };
                                        if matches!(
                                            self.vault.import_segment_with_witness_and_limits(
                                                &held,
                                                &bytes,
                                                self.logical_limits
                                            )?,
                                            ImportOutcome::Imported
                                        ) {
                                            ignored_closed.remove(author);
                                            report.applied_segments += 1;
                                            progress = true;
                                            break;
                                        }
                                    }
                                }
                                key_gap |= missing.is_empty();
                                deferred_seen = true;
                                deferred = true;
                                continue;
                            }
                            Ok(ImportOutcome::Ignored) => {
                                ignored = true;
                                continue;
                            }
                            Ok(ImportOutcome::Held) => {
                                held_seen = true;
                                held_authors.insert(*device);
                                known_held.insert(*device);
                                ignored = true;
                                continue;
                            }
                            Ok(ImportOutcome::Rejected(_reason)) => {
                                // Core commits a segment before it can tell whether
                                // a later segment of another author authorizes its
                                // position. A stored segment is progress, not a
                                // refusal: the author stays open for its successors.
                                if self
                                    .local_seen()?
                                    .get(device)
                                    .is_some_and(|stored| *stored >= *seq)
                                {
                                    progress = true;
                                    handled = true;
                                    break;
                                }
                                tracing::warn!(%device, seq, error_code = "store_segment_rejected", "Rejected a store segment");
                                report.rejected_segments += 1;
                                rejected_authors.insert(*device);
                                blocked.insert(*device);
                                handled = true;
                                break;
                            }
                            Err(error @ cipherfs::core::Error::UnsupportedFormat { .. }) => {
                                tracing::warn!(%device, seq, error_code = "unsupported_wire_format", "Store segment requires a newer wire format");
                                failure.get_or_insert(error);
                                format_blocks.insert(*device, *seq);
                                blocked.insert(*device);
                                handled = true;
                                break;
                            }
                            Err(cipherfs::core::Error::Corrupted(message)) => {
                                tracing::warn!(%device, seq, "Store segment failed authentication");
                                failure.get_or_insert(cipherfs::core::Error::Corrupted(message));
                                corruption_seen = true;
                                blocked.insert(*device);
                                handled = true;
                                break;
                            }
                            Err(error) => return Err(error.into()),
                        }
                        if handled {
                            break;
                        }
                    }
                    if deferred && !handled {
                        stop = true;
                    }
                    if ignored && !handled && !deferred {
                        ignored_closed.insert(*device);
                        blocked.insert(*device);
                        break;
                    }
                    if blocked.contains(device) || stop || !handled {
                        break;
                    }
                }
            }
            if progress {
                for device in &held_authors {
                    blocked.remove(device);
                }
            }
            if !progress {
                if held_seen && deferred_seen && !reconsidered_held {
                    reconsidered_held = true;
                    for device in held_authors {
                        blocked.remove(&device);
                    }
                    continue;
                }
                if key_gap && !discovery_attempted && !corruption_seen {
                    discovery_attempted = true;
                    let (learned, format_error) =
                        self.discover_authority_keys(remote, cache, &format_blocks)?;
                    failure = failure.or(format_error);
                    if learned {
                        continue;
                    }
                }
                break;
            }
        }
        let seen = self.local_seen()?;
        let mut pending = 0u64;
        for (device, segments) in remote {
            if ignored_closed.contains(device) {
                continue;
            }
            let have = seen.get(device).copied().unwrap_or(0);
            let mut suffix = segments.range(have + 1..).peekable();
            // Recovery already verified the cutoff. Still offer those originals
            // as evidence, but an unreadable revoked tail cannot keep the new
            // device receive-only. Eligible dependents remain pending above.
            if recovering
                && let Some((seq, _)) = suffix.peek()
                && self.vault.is_revoked_position(device, **seq)?
            {
                continue;
            }
            pending += (suffix.count() as u64)
                .saturating_sub(u64::from(rejected_authors.contains(device)));
        }
        report.pending_segments = pending;
        Ok(failure)
    }

    /// A repair may lie beyond an undecryptable predecessor. Gather candidates
    /// without importing them; Core validates complete chains before saving keys.
    fn discover_authority_keys(
        &self,
        remote: &RemoteIndex,
        cache: &mut IndexCache,
        blocked_formats: &BTreeMap<DeviceId, u64>,
    ) -> Result<(bool, Option<cipherfs::core::Error>), SyncEngineError> {
        let mut proof = Vec::new();
        let mut size_bytes = 0u64;
        let core_limits = self.logical_limits;
        let budget_size_bytes = self.logical_limits.max_wire_size_bytes() as u64;
        let mut format_error = None;
        let mut blocked_formats = blocked_formats.clone();
        for (device, segments) in remote {
            let closed = self.vault.closed_member_position(*device)?;
            for (seq, source) in segments {
                if closed.is_some_and(|position| *seq > position.seq) {
                    continue;
                }
                if blocked_formats
                    .get(device)
                    .is_some_and(|blocked_seq| seq >= blocked_seq)
                {
                    continue;
                }
                match self.vault.check_format_block(device, *seq) {
                    Ok(()) => {}
                    Err(error @ cipherfs::core::Error::UnsupportedFormat { .. }) => {
                        format_error.get_or_insert(error);
                        blocked_formats.insert(*device, *seq);
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                }
                if self.vault.holds_segment(device, *seq)? {
                    continue;
                }
                if proof.len() >= core_limits.max_entries_count() {
                    return Ok((false, format_error));
                }
                let Fetch::Found(bytes) = self.fetch_index_segment(source, device, *seq, cache)?
                else {
                    return Ok((false, format_error));
                };
                if let IndexSource::Segment(name) = source {
                    if !name.matches_payload(&bytes) {
                        return Ok((false, format_error));
                    }
                }
                let len = bytes.len() as u64;
                if len > budget_size_bytes.saturating_sub(size_bytes) {
                    return Ok((false, format_error));
                }
                if let Err(error @ cipherfs::core::Error::UnsupportedFormat { .. }) =
                    cipherfs::core::index::segment::verify_signature(&bytes)
                {
                    format_error.get_or_insert(error);
                    blocked_formats.insert(*device, *seq);
                    continue;
                }
                size_bytes += len;
                proof.push(bytes);
            }
        }
        match self.vault.import_authority_keys(&proof, core_limits) {
            Ok(count) => Ok((count > 0, format_error)),
            Err(error @ cipherfs::core::Error::UnsupportedFormat { .. }) => {
                Ok((false, format_error.or(Some(error))))
            }
            Err(error) => {
                tracing::warn!(
                    error_code = "invalid_epoch_key_proof",
                    error = ?error,
                    "Ignored an incomplete or invalid epoch key proof"
                );
                Ok((false, format_error))
            }
        }
    }

    /// Put every held segment the store does not list, in chain order per
    /// device, then remember what the store now holds.
    fn push_metadata(
        &self,
        store_id: &StoreId,
        start: &BTreeMap<DeviceId, u64>,
        remote: &RemoteIndex,
        report: &mut SyncReport,
    ) -> Result<(), SyncEngineError> {
        let marks = self.offer_metadata(store_id, &self.local_seen()?, start, remote, report)?;
        self.vault.set_store_marks(store_id, &marks)?;
        Ok(())
    }

    /// Offer the log of each device in `local` up to the position given there.
    fn offer_metadata(
        &self,
        store_id: &StoreId,
        local: &BTreeMap<DeviceId, u64>,
        start: &BTreeMap<DeviceId, u64>,
        remote: &RemoteIndex,
        report: &mut SyncReport,
    ) -> Result<BTreeMap<DeviceId, u64>, SyncEngineError> {
        if self.store.index_layout() == crate::sync::object_store::IndexLayout::Containers {
            return self.offer_metadata_containers(store_id, local, start, remote, report);
        }
        let floors: Vec<(DeviceId, u64)> = local
            .keys()
            .map(|device| (*device, start.get(device).copied().unwrap_or(0)))
            .collect();
        let tracked = self.store.requires_upload_confirmation();
        let written = if tracked {
            self.backlog(store_id, |backlog| backlog.index_written.clone())?
        } else {
            BTreeMap::new()
        };
        // Segments written in an earlier round are not offered again: an
        // unconfirmed early segment must not hold back every later one.
        let mut begins = BTreeMap::new();
        let mut pending: BTreeMap<DeviceId, Vec<u64>> = BTreeMap::new();
        let mut listed_exact: BTreeMap<DeviceId, BTreeSet<u64>> = BTreeMap::new();
        let backlog_full =
            tracked && self.backlog(store_id, |backlog| backlog.count_full(&self.upload_policy))?;
        for (device, floor) in &floors {
            let listed = remote.get(device);
            let top = local.get(device).copied().unwrap_or(0);
            let begin = (*floor).max(written.get(device).copied().unwrap_or(0).min(top));
            begins.insert(*device, begin);
            if backlog_full {
                continue;
            }
            let mut missing = Vec::new();
            for seq in (begin + 1..=top).take(SYNC_INDEX_SEGMENT_MAX_COUNT) {
                // A listed position alone cannot acknowledge our accepted
                // chain: the complete name must match its original bytes.
                if let Some(IndexSource::Segment(name)) = listed.and_then(|listed| listed.get(&seq))
                {
                    if !self.store.requires_upload_confirmation()
                        && self.vault.read_segment(name)?.is_some()
                    {
                        listed_exact.entry(*device).or_default().insert(seq);
                        continue;
                    }
                }
                missing.push(seq);
            }
            if !missing.is_empty() {
                pending.insert(*device, missing);
            }
        }
        let mut pushed: BTreeMap<DeviceId, BTreeSet<u64>> = BTreeMap::new();
        self.push_segments_only(store_id, &pending, &mut pushed, report)?;
        // The store holds a device's log up to the first gap above the start.
        let mut marks = BTreeMap::new();
        let mut now_written = BTreeMap::new();
        for (device, floor) in floors {
            let pushed = pushed.get(&device);
            let listed = listed_exact.get(&device);
            let mut written = begins.get(&device).copied().unwrap_or(floor);
            while pushed.is_some_and(|pushed| pushed.contains(&(written + 1)))
                || listed.is_some_and(|listed| listed.contains(&(written + 1)))
            {
                written += 1;
            }
            now_written.insert(device, written);
            // Only provider-confirmed segments advance the shared mark.
            let mut mark = floor;
            while mark < written && mark - floor < SYNC_INDEX_CONFIRMATION_MAX_COUNT {
                if !self.index_upload_confirmed(store_id, &device, mark + 1)? {
                    if tracked {
                        if let Some((name, _)) = self.vault.segment(&device, mark + 1)? {
                            // Rediscovered after a restart: pending, but not
                            // evidence that the provider is making progress.
                            self.record_upload(store_id, name, false)?;
                        }
                    }
                    break;
                }
                mark += 1;
            }
            marks.insert(device, mark);
        }
        if tracked {
            self.backlog(store_id, |backlog| {
                backlog.index_written.extend(now_written)
            })?;
        }
        if self.index_frontier_uploads_confirmed(store_id)? {
            Ok(marks)
        } else {
            Ok(BTreeMap::new())
        }
    }

    fn push(
        &self,
        store_id: &StoreId,
        start: &BTreeMap<DeviceId, u64>,
        remote: &RemoteIndex,
        cache: &mut ContentRoundCache,
        report: &mut SyncReport,
    ) -> Result<(), SyncEngineError> {
        self.refresh_upload_backlog(store_id)?;
        self.push_metadata(store_id, start, remote, report)?;
        if self.store.carries_content() {
            let passes = if self.remote_pack_barrier {
                MAX_ROUND_PASSES
            } else {
                1
            };
            for _ in 0..passes {
                let progressed = self.push_with_content_with_cache(store_id, cache, report)?;
                if self.publication_barrier {
                    self.vault.flush_pending_records()?;
                }
                // Slot publication can append metadata after the first offer pass.
                let marks = self.offer_metadata(
                    store_id,
                    &self.local_seen()?,
                    &self.vault.store_marks(store_id)?,
                    remote,
                    report,
                )?;
                let confirmation_progressed =
                    self.advance_store_content_with_cache(store_id, Some(&marks), cache, report)?;
                if report.waiting_for_content_segments == 0
                    || !(progressed || confirmation_progressed)
                {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Publish this device's position when it changed (it now includes
    /// what this round pushed) and put that one segment right away.
    fn publish_position(
        &self,
        store_id: &StoreId,
        remote: &RemoteIndex,
        report: &mut SyncReport,
    ) -> Result<BTreeMap<DeviceId, u64>, SyncEngineError> {
        if self.vault.manifest_resend_due()? {
            return Ok(BTreeMap::new());
        }
        let own = self.vault.device_id()?;
        let before = self.local_seen()?.get(&own).copied().unwrap_or(0);
        if !self.vault.publish_sync_position()? {
            return Ok(BTreeMap::new());
        }
        report.position_published = true;
        if self.publication_barrier {
            self.vault.flush_pending_records()?;
        }
        if self.store.index_layout() == crate::sync::object_store::IndexLayout::Containers {
            // The new position joins the tail or the next container with
            // everything else; it is not put on its own.
            let marks = self.offer_metadata(
                store_id,
                &self.local_seen()?,
                &self.vault.store_marks(store_id)?,
                remote,
                report,
            )?;
            return Ok(marks
                .get(&own)
                .map(|mark| BTreeMap::from([(own, *mark)]))
                .unwrap_or_default());
        }
        let after = self.local_seen()?.get(&own).copied().unwrap_or(0);
        let mut mark = self
            .vault
            .store_marks(store_id)?
            .get(&own)
            .copied()
            .unwrap_or(0);
        for seq in before + 1..=after {
            let put = self.put_segment(store_id, &own, seq, report)?;
            if put.is_some_and(|result| !matches!(result, PutResult::Deferred | PutResult::Ignored))
                && mark + 1 == seq
                && self.index_upload_confirmed(store_id, &own, seq)?
            {
                mark = seq;
            }
        }
        if self.index_frontier_uploads_confirmed(store_id)? {
            Ok(BTreeMap::from([(own, mark)]))
        } else {
            Ok(BTreeMap::new())
        }
    }

    fn put_segment(
        &self,
        store_id: &StoreId,
        device: &DeviceId,
        seq: u64,
        report: &mut SyncReport,
    ) -> Result<Option<PutResult>, SyncEngineError> {
        let Some((name, bytes)) = self.vault.segment(device, seq)? else {
            return Ok(None);
        };
        if let Some(store_id) = self.store.volume_store_id() {
            let mut cache = ContentRoundCache::default();
            let mut round = self.content_round(store_id, &mut cache)?;
            // Admission precedes this version's remote metadata offer.
            self.admit_segment_placements(&mut round, store_id, device, seq)?;
        }
        let result = self.store.put(&name, &mut bytes.as_slice())?;
        if result == PutResult::Created {
            report.uploaded_segments += 1;
            report.uploaded_size_bytes += bytes.len() as u64;
        }
        if !matches!(result, PutResult::Deferred | PutResult::Ignored) {
            self.record_upload(store_id, name, result == PutResult::Created)?;
        }
        Ok(Some(result))
    }

    /// Peers import pushed segments only once their dependencies are
    /// present; retry deferred devices while others make progress.
    fn push_segments_only(
        &self,
        store_id: &StoreId,
        pending: &BTreeMap<DeviceId, Vec<u64>>,
        pushed: &mut BTreeMap<DeviceId, BTreeSet<u64>>,
        report: &mut SyncReport,
    ) -> Result<(), SyncEngineError> {
        let mut cursor: BTreeMap<DeviceId, usize> = BTreeMap::new();
        for _ in 0..MAX_ROUND_PASSES {
            let mut progress = false;
            for (device, positions) in pending {
                let position = cursor.entry(*device).or_default();
                while let Some(seq) = positions.get(*position) {
                    match self.put_segment(store_id, device, *seq, report)? {
                        None | Some(PutResult::Deferred | PutResult::Ignored) => break,
                        Some(_) => {}
                    }
                    pushed.entry(*device).or_default().insert(*seq);
                    *position += 1;
                    progress = true;
                }
            }
            if !progress {
                break;
            }
        }
        Ok(())
    }

    // Experimental checkpoint/multipart profiles retain their physical-object
    // barrier. The core profile can prove exact index and pack dependencies.
    fn uses_scoped_upload_confirmation(&self) -> Result<bool, SyncEngineError> {
        if let Some(scoped) = self.scoped_confirmation.get() {
            return Ok(*scoped);
        }
        let mut options = self.store.options;
        options.audit_publication_enabled = false;
        let scoped = self.store.requires_upload_confirmation()
            && options == Default::default()
            && self
                .store
                .upload_state(crate::sync::UploadTarget::Descriptor)?
                != crate::sync::UploadState::Unsupported;
        Ok(*self.scoped_confirmation.get_or_init(|| scoped))
    }

    // Index marks never imply content, for either role: a segment and the
    // identity objects are confirmed exactly here, and every unit's pack is
    // confirmed exactly before a content mark, holder or eviction covers it.
    fn index_frontier_uploads_confirmed(
        &self,
        store_id: &StoreId,
    ) -> Result<bool, SyncEngineError> {
        self.identity_uploads_confirmed(store_id)
    }

    fn identity_uploads_confirmed(&self, store_id: &StoreId) -> Result<bool, SyncEngineError> {
        if !self.store.requires_upload_confirmation() {
            return Ok(true);
        }
        if !self.uses_scoped_upload_confirmation()? {
            return Ok(crate::sync::cloud_folder::uploads_confirmed(&self.store)?);
        }
        if self.identity_confirmed.get().is_some() {
            return Ok(true);
        }
        if self
            .store
            .upload_state(crate::sync::UploadTarget::Descriptor)?
            != crate::sync::UploadState::Uploaded
        {
            return Ok(false);
        }
        let name = ObjectName::Store(*store_id);
        if self
            .store
            .upload_state(crate::sync::UploadTarget::Object(&name))?
            != crate::sync::UploadState::Uploaded
        {
            return Ok(false);
        }
        let _ = self.identity_confirmed.set(());
        Ok(true)
    }

    fn index_upload_confirmed(
        &self,
        store_id: &StoreId,
        device: &DeviceId,
        seq: u64,
    ) -> Result<bool, SyncEngineError> {
        if !self.uses_scoped_upload_confirmation()? {
            return Ok(true);
        }
        if self.store.index_layout() == crate::sync::object_store::IndexLayout::Containers {
            let covering = self.backlog(store_id, |backlog| {
                backlog.index_containers.get(device).and_then(|containers| {
                    containers
                        .range(..=seq)
                        .rev()
                        .map(|(_, name)| *name)
                        .find(|name| {
                            matches!(name, ObjectName::SegmentContainer { last, .. } if *last >= seq)
                        })
                })
            })?;
            let Some(name) = covering else {
                return Ok(false);
            };
            return Ok(self
                .store
                .upload_state(crate::sync::UploadTarget::Object(&name))?
                == crate::sync::UploadState::Uploaded);
        }
        let Some((name, _)) = self.vault.segment(device, seq)? else {
            return Ok(false);
        };
        Ok(self
            .store
            .upload_state(crate::sync::UploadTarget::Object(&name))?
            == crate::sync::UploadState::Uploaded)
    }

    fn content_dependencies_uploaded(&self, store_id: &StoreId) -> Result<bool, SyncEngineError> {
        if !self.identity_uploads_confirmed(store_id)? {
            return Ok(false);
        }
        if self.uses_scoped_upload_confirmation()? {
            // A data acknowledgment must also preserve configured recovery.
            // This envelope is stable until authority/epoch state changes.
            match self.vault.recovery_envelope(self.logical_limits) {
                Ok(Some((name, _))) => {
                    if self
                        .store
                        .upload_state(crate::sync::UploadTarget::Object(&name))?
                        != crate::sync::UploadState::Uploaded
                    {
                        return Ok(false);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "Failed to inspect recovery envelope for upload confirmation");
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn pack_upload_confirmed(
        &self,
        round: &mut ContentPush<'_>,
        pack: &ObjectName,
    ) -> Result<bool, SyncEngineError> {
        if !self.uses_scoped_upload_confirmation()? {
            return Ok(true);
        }
        if round.cache.provider_confirmed_packs.contains(pack) {
            return Ok(true);
        }
        let confirmed = !round.cache.provider_pending_packs.contains(pack)
            && self
                .store
                .upload_state(crate::sync::UploadTarget::Object(pack))?
                == crate::sync::UploadState::Uploaded;
        let cache = if confirmed {
            &mut round.cache.provider_confirmed_packs
        } else {
            &mut round.cache.provider_pending_packs
        };
        // Cache only a bounded page of immutable identities, never file bodies.
        if cache.len() < 1024 {
            cache.insert(*pack);
        }
        if confirmed {
            self.backlog(&round.store_id, |backlog| backlog.confirm(pack))?;
        } else {
            round.unit_blocker = Some("pack_upload_pending");
            round.unit_blocker_source = None;
            // Rediscovered after a restart: pending, but not evidence of progress.
            self.record_upload(&round.store_id, *pack, false)?;
        }
        Ok(confirmed)
    }

    fn backlog<T>(
        &self,
        store_id: &StoreId,
        f: impl FnOnce(&mut crate::sync::upload_backlog::StoreBacklog) -> T,
    ) -> Result<T, SyncEngineError> {
        Ok(crate::sync::upload_backlog::with(
            self.vault.device_id()?,
            *store_id,
            f,
        ))
    }

    /// Track a written object until the provider confirms it.
    fn record_upload(
        &self,
        store_id: &StoreId,
        name: ObjectName,
        created: bool,
    ) -> Result<(), SyncEngineError> {
        if !self.store.requires_upload_confirmation() {
            return Ok(());
        }
        let now = std::time::Instant::now();
        self.backlog(store_id, |backlog| backlog.record(name, created, now))
    }

    /// Whether written-but-unconfirmed uploads reach the local budget.
    fn upload_backlog_full(&self, store_id: &StoreId) -> Result<bool, SyncEngineError> {
        if !self.store.requires_upload_confirmation() {
            return Ok(false);
        }
        self.backlog(store_id, |backlog| backlog.full(&self.upload_policy))
    }

    /// Probe a bounded page of pending objects, forget confirmed ones and
    /// re-create those stuck while the provider confirms newer objects.
    fn refresh_upload_backlog(&self, store_id: &StoreId) -> Result<(), SyncEngineError> {
        if !self.store.requires_upload_confirmation() {
            return Ok(());
        }
        let page = self.backlog(store_id, |backlog| {
            backlog.probe_page(self.upload_policy.probe_max_count)
        })?;
        let mut states = Vec::with_capacity(page.len());
        for name in page {
            let uploaded = self
                .store
                .upload_state(crate::sync::UploadTarget::Object(&name))?
                == crate::sync::UploadState::Uploaded;
            states.push((name, uploaded));
        }
        let now = std::time::Instant::now();
        let due = self.backlog(store_id, |backlog| {
            for (name, uploaded) in &states {
                if *uploaded {
                    backlog.confirm(name);
                } else if let Some(entry) = backlog.pending.get_mut(name) {
                    entry.probed = Some(now);
                }
            }
            states
                .iter()
                .filter(|(name, uploaded)| {
                    !uploaded && backlog.recreate_due(name, &self.upload_policy, now)
                })
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
        })?;
        for name in due {
            self.recreate_stuck_object(store_id, name, now)?;
        }
        Ok(())
    }

    /// Publish a stuck object's identical bytes again under its unchanged name.
    fn recreate_stuck_object(
        &self,
        store_id: &StoreId,
        name: ObjectName,
        now: std::time::Instant,
    ) -> Result<(), SyncEngineError> {
        let (pending_age_ms, size_bytes) = self.backlog(store_id, |backlog| {
            backlog.pending.get(&name).map_or((0, 0), |entry| {
                (
                    now.saturating_duration_since(entry.first_seen).as_millis() as u64,
                    entry.size_bytes,
                )
            })
        })?;
        let object_kind = object_kind(&name);
        let outcome = self.store.recreate_object(&name);
        let max_count = self.upload_policy.recreate_max_count;
        let attempt = |backlog: &mut crate::sync::upload_backlog::StoreBacklog, exhaust: bool| {
            backlog.pending.get_mut(&name).map_or(0, |entry| {
                entry.recreated_count = if exhaust {
                    max_count
                } else {
                    entry.recreated_count.saturating_add(1)
                };
                entry.recreated = Some(now);
                entry.recreated_count
            })
        };
        match outcome {
            Ok(true) => {
                let recreated_count = self.backlog(store_id, |backlog| attempt(backlog, false))?;
                tracing::info!(
                    error_code = "cloud_object_recreated",
                    object_kind,
                    size_bytes,
                    pending_age_ms,
                    recreated_count,
                    "Re-created an object the provider has not uploaded while it uploads newer ones"
                );
            }
            Ok(false) => {
                // Gone or no longer matching: never written again. A missing
                // index segment is offered again from the local log.
                self.backlog(store_id, |backlog| {
                    backlog.forget(&name);
                    if let ObjectName::Segment { device, seq, .. } = name {
                        if let Some(written) = backlog.index_written.get_mut(&device) {
                            *written = (*written).min(seq.saturating_sub(1));
                        }
                    }
                    if let ObjectName::SegmentContainer { device, first, .. } = name {
                        if let Some(containers) = backlog.index_containers.get_mut(&device) {
                            containers.remove(&first);
                        }
                        if let Some(written) = backlog.index_written.get_mut(&device) {
                            *written = (*written).min(first.saturating_sub(1));
                        }
                    }
                })?;
                tracing::warn!(
                    error_code = "cloud_object_recreate_skipped",
                    object_kind,
                    pending_age_ms,
                    "A stuck object was absent or did not match its name; it was not rewritten"
                );
            }
            Err(ObjectStoreError::Unsupported(_)) => {
                self.backlog(store_id, |backlog| attempt(backlog, true))?;
                tracing::debug!(
                    error_code = "cloud_object_recreate_unsupported",
                    object_kind,
                    "The store cannot re-create a stuck object"
                );
            }
            Err(error @ ObjectStoreError::AuthorizationRequired { .. }) => {
                return Err(error.into());
            }
            Err(_error) => {
                let recreated_count = self.backlog(store_id, |backlog| attempt(backlog, false))?;
                tracing::warn!(
                    error_code = "cloud_object_recreate_failed",
                    object_kind,
                    pending_age_ms,
                    recreated_count,
                    "Re-creating a stuck object failed; it is retried after a longer wait"
                );
            }
        }
        let exhausted = self.backlog(store_id, |backlog| {
            backlog
                .pending
                .get(&name)
                .is_some_and(|entry| entry.recreated_count >= max_count)
        })?;
        if exhausted && max_count > 0 {
            tracing::warn!(
                error_code = "cloud_object_recreate_exhausted",
                object_kind,
                pending_age_ms,
                "A stuck object stays pending after its last re-creation"
            );
        }
        Ok(())
    }

    /// Bytes one round may put. A store that confirms uploads is bounded by
    /// its upload backlog, not by a fixed batch: each round ends with
    /// provider barriers that walk the whole store, so a fixed batch would
    /// let that walk, which grows with the store, set the drain rate while
    /// content confirmation waits for packs still queued behind it.
    fn content_upload_budget_bytes(&self) -> u64 {
        if self.store.requires_upload_confirmation() {
            self.upload_policy.unconfirmed_max_size_bytes
        } else {
            SYNC_PACK_UPLOAD_MAX_BYTES
        }
    }

    fn content_round<'c>(
        &self,
        store_id: StoreId,
        cache: &'c mut ContentRoundCache,
    ) -> Result<ContentPush<'c>, SyncEngineError> {
        Ok(ContentPush {
            store_id,
            locator_index: self.vault.pack_locator_index()?,
            cache,
            unit_blocker: None,
            unit_blocker_source: None,
            metadata_delivery_frontier: BTreeMap::new(),
            confirmation_packs: BTreeSet::new(),
            uploaded_bytes: 0,
            restored_packs: 0,
            staged_lost_repair: false,
            sealed_open_packs: false,
            deferred: false,
            completed_uploads: Vec::new(),
        })
    }

    /// Record durable puts and retire their staging preparations in one batch.
    fn commit_pack_uploads(&self, round: &mut ContentPush<'_>) -> Result<(), SyncEngineError> {
        if round.completed_uploads.is_empty() {
            return Ok(());
        }
        self.vault
            .publish_remote_pack_uploads(&round.store_id, &round.completed_uploads)?;
        round.completed_uploads.clear();
        Ok(())
    }

    /// Offer sealed staging packs without reading individual file bodies.
    #[allow(dead_code)]
    fn push_with_content(
        &self,
        store_id: &StoreId,
        report: &mut SyncReport,
    ) -> Result<bool, SyncEngineError> {
        let mut cache = ContentRoundCache::default();
        self.push_with_content_with_cache(store_id, &mut cache, report)
    }

    fn push_with_content_with_cache(
        &self,
        store_id: &StoreId,
        cache: &mut ContentRoundCache,
        report: &mut SyncReport,
    ) -> Result<bool, SyncEngineError> {
        self.vault.flush_full_storage()?;
        self.vault.settle_configured_staging()?;
        self.vault.backfill_store_preparations(store_id)?;
        let _drain = self.vault.begin_staging_drain()?;
        let mut round = self.content_round(*store_id, cache)?;
        let result = self.push_round_content(&mut round, report);
        // Uploaded packs are published within their round even when it stops early.
        let flushed = self.commit_pack_uploads(&mut round);
        let progressed = result?;
        flushed?;
        self.collect_confirmation_packs(&round, report);
        Ok(progressed)
    }

    /// First pending preparation for this store not already put in this round.
    fn next_pending_remote_pack(
        &self,
        round: &mut ContentPush<'_>,
    ) -> Result<Option<cipherfs::core::PreparedRemotePack>, SyncEngineError> {
        const PAGE: usize = 8;
        loop {
            let page = self
                .vault
                .pending_remote_packs_for_store(round.store_id, PAGE)?;
            if let Some(next) = page.iter().find(|candidate| {
                !round
                    .completed_uploads
                    .iter()
                    .any(|pack| pack.prepared.pack_id == candidate.prepared.pack_id)
            }) {
                return Ok(Some(next.clone()));
            }
            if page.len() < PAGE || round.completed_uploads.is_empty() {
                break;
            }
            self.commit_pack_uploads(round)?;
        }
        Ok(None)
    }

    fn push_round_content(
        &self,
        round: &mut ContentPush<'_>,
        report: &mut SyncReport,
    ) -> Result<bool, SyncEngineError> {
        while round.uploaded_bytes < self.content_upload_budget_bytes()
            && !self.upload_backlog_full(&round.store_id)?
        {
            let preparation = match self.next_pending_remote_pack(round)? {
                Some(preparation) => preparation,
                None => {
                    if self.vault.manifest_resend_due()? {
                        break;
                    }
                    let Some(preparation) =
                        self.vault.flush_remote_pack(self.remote_pack_barrier)?
                    else {
                        break;
                    };
                    preparation
                }
            };
            let pack = match FinishedPack::recover(self.vault, preparation.clone()) {
                Ok(pack) => pack,
                Err(
                    error @ (cipherfs::core::Error::Io(_) | cipherfs::core::Error::Corrupted(_)),
                ) => {
                    if !self.vault.prepared_remote_pack_is_damaged(&preparation)? {
                        return Err(error.into());
                    }
                    self.retry_damaged_staged_pack(round, &preparation, report)?;
                    if round.deferred {
                        break;
                    }
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            self.upload_pack(round, pack, report)?;
            if round.deferred {
                break;
            }
        }
        Ok(round.uploaded_bytes != 0)
    }

    fn retry_damaged_staged_pack(
        &self,
        round: &mut ContentPush<'_>,
        preparation: &cipherfs::core::PreparedRemotePack,
        report: &mut SyncReport,
    ) -> Result<(), SyncEngineError> {
        let name = preparation.locator.pack;
        let units = &preparation.locator.units();
        let published = self
            .vault
            .pack_slot_publication(preparation.prepared.pack_id)?
            .is_some();
        if published {
            match self.store.get(&name)? {
                Fetch::Found(bytes) if name.matches_payload(&bytes) => {
                    if self.pack_upload_confirmed(round, &name)? {
                        self.vault.mark_store_packs(&round.store_id, &[name])?;
                        self.vault
                            .complete_remote_pack_upload(preparation, &round.store_id)?;
                    } else {
                        round.deferred = true;
                    }
                    return Ok(());
                }
                Fetch::Found(_) => return Err(ObjectStoreError::Integrity.into()),
                Fetch::NotArrived => {
                    self.vault.forget_store_pack(round.store_id, name)?;
                    round.cache.present_packs.remove(&name);
                    round.cache.provider_confirmed_packs.remove(&name);
                    round.cache.absent_packs.insert(name);
                }
            }
        }

        let hashes = units.iter().map(|(hash, _, _)| *hash).collect::<Vec<_>>();
        let required = if published {
            self.vault.unretired_units(&hashes)?
        } else {
            hashes.into_iter().collect()
        };
        round
            .cache
            .present
            .retain(|(hash, _)| !required.contains(hash));
        let mut source = Vec::new();
        for (hash, _, length) in units {
            if !required.contains(hash) {
                continue;
            }
            match self.vault.ciphertext_for_pack_repair(hash, *length) {
                Ok(Some(bytes)) => source.push((*hash, bytes)),
                Ok(None)
                | Err(cipherfs::core::Error::ContentUnavailable)
                | Err(cipherfs::core::Error::NetworkError(_)) => (),
                Err(error) => return Err(error.into()),
            }
        }
        if published && source.len() == units.len() {
            return self
                .vault
                .restore_prepared_pack_bytes(preparation, &source)
                .map_err(Into::into);
        }
        let recovered: BTreeSet<_> = source.iter().map(|(hash, _)| *hash).collect();
        let missing: BTreeSet<_> = required
            .into_iter()
            .filter(|hash| !recovered.contains(hash))
            .collect();
        // The repair producer preserves any verified units in a new slot.
        let mut replacements = Vec::new();
        for (hash, bytes) in source {
            replacements.extend(self.vault.append_remote_pack_unit(hash, &bytes)?);
        }
        if let Some(tail) = self.vault.flush_repair_pack()? {
            replacements.push(tail);
        }
        if missing.is_empty() {
            self.vault
                .replace_damaged_staged_pack(preparation, &replacements)?;
        } else {
            if published {
                self.vault
                    .discard_lost_published_staged_pack(preparation, &missing)?;
            } else {
                self.vault.cancel_remote_pack_upload(preparation)?;
            }
            report.lost_pack_preparations.push(LostPackPreparation {
                pack: name,
                missing_units_count: missing.len() as u64,
            });
        }
        Ok(())
    }

    /// Advance only through segments whose every live unit has an exact store confirmation.
    #[allow(dead_code)]
    fn advance_store_content(
        &self,
        store_id: &StoreId,
        index_marks: Option<&BTreeMap<DeviceId, u64>>,
        report: &mut SyncReport,
    ) -> Result<bool, SyncEngineError> {
        let mut cache = ContentRoundCache::default();
        self.advance_store_content_with_cache(store_id, index_marks, &mut cache, report)
    }

    fn advance_store_content_with_cache(
        &self,
        store_id: &StoreId,
        index_marks: Option<&BTreeMap<DeviceId, u64>>,
        cache: &mut ContentRoundCache,
        report: &mut SyncReport,
    ) -> Result<bool, SyncEngineError> {
        let mut round = self.content_round(*store_id, cache)?;
        let mut waiting = BTreeSet::new();
        report.content_blocker = None;
        let current = self.vault.store_content_marks(store_id)?;
        let mut changed = BTreeMap::new();
        let mut metadata = self.vault.store_marks(store_id)?;
        if let Some(index) = index_marks {
            for (device, seq) in index {
                metadata
                    .entry(*device)
                    .and_modify(|current| *current = (*current).max(*seq))
                    .or_insert(*seq);
            }
        }
        round.metadata_delivery_frontier = self.vault.confirmed_delivery_frontier(&metadata)?;
        for (device, top) in &metadata {
            let floor = current.get(&device).copied().unwrap_or(0);
            let mut mark = floor;
            for seq in (floor + 1..=*top).take(SYNC_CONTENT_SEGMENT_MAX_COUNT) {
                let blocker = |reason| ContentConfirmationBlocker {
                    device: device.to_string(),
                    segment_sequence: seq,
                    reason,
                    metadata_deficit: None,
                };
                let Some(source) = self.vault.applied_source_reference(*device, seq)? else {
                    report
                        .content_blocker
                        .get_or_insert_with(|| blocker("applied_source_missing"));
                    break;
                };
                if !self.confirm_source_metadata(&mut round, source, &metadata)? {
                    report
                        .content_blocker
                        .get_or_insert_with(|| blocker("causal_metadata_pending"));
                    break;
                }
                let mut complete = true;
                if let Some(store_id) = self.store.volume_store_id() {
                    'file_loop: for (file, segment_units) in
                        self.vault.segment_version_units(device, seq)?
                    {
                        if segment_units.is_empty() {
                            continue;
                        }
                        let planned = self.file_placement(&mut round, store_id, file)?;
                        let placement = self
                            .store
                            .find_complete_version_placement(&segment_units, &round.locator_index)?
                            .unwrap_or(planned);
                        for (hash, _) in segment_units {
                            if !self.unit_in_store(
                                &mut round,
                                &hash,
                                Some(&placement),
                                Some(&metadata),
                            )? {
                                if report.content_blocker.is_none() {
                                    let mut pending = blocker(
                                        round.unit_blocker.unwrap_or("unit_or_catalogue_pending"),
                                    );
                                    if let Some(source) = round.unit_blocker_source {
                                        pending.metadata_deficit =
                                            self.metadata_confirmation_deficit(source, &metadata)?;
                                    }
                                    report.content_blocker = Some(pending);
                                }
                                complete = false;
                                break 'file_loop;
                            }
                        }
                    }
                } else {
                    for (hash, _) in self.vault.segment_units(device, seq)? {
                        if !self.unit_in_store(&mut round, &hash, None, Some(&metadata))? {
                            if report.content_blocker.is_none() {
                                let mut pending = blocker(
                                    round.unit_blocker.unwrap_or("unit_or_catalogue_pending"),
                                );
                                if let Some(source) = round.unit_blocker_source {
                                    pending.metadata_deficit =
                                        self.metadata_confirmation_deficit(source, &metadata)?;
                                }
                                report.content_blocker = Some(pending);
                            }
                            complete = false;
                            break;
                        }
                    }
                }
                if !complete {
                    break;
                }
                mark = seq;
            }
            if mark > floor {
                changed.insert(*device, mark);
            }
            // Exhausting the bounded page is unfinished work even if every
            // visited source was empty. A later page can own the first unit.
            if mark < *top {
                waiting.insert(*device);
                report
                    .content_blocker
                    .get_or_insert_with(|| ContentConfirmationBlocker {
                        device: device.to_string(),
                        segment_sequence: mark + 1,
                        reason: "confirmation_page_budget",
                        metadata_deficit: None,
                    });
            }
        }
        let progressed = !changed.is_empty() && self.content_dependencies_uploaded(store_id)?;
        if progressed {
            if let Some(index) = index_marks {
                self.vault
                    .set_store_marks_and_content_marks(store_id, index, &changed)?;
            } else {
                self.vault.set_store_content_marks(store_id, &changed)?;
            }
        } else {
            if let Some(index) = index_marks {
                self.vault.set_store_marks(store_id, index)?;
            }
        }
        if !progressed && !changed.is_empty() {
            waiting.extend(changed.keys().copied());
            if let Some((device, mark)) = changed.first_key_value() {
                report
                    .content_blocker
                    .get_or_insert_with(|| ContentConfirmationBlocker {
                        device: device.to_string(),
                        segment_sequence: *mark,
                        reason: "provider_upload_pending",
                        metadata_deficit: None,
                    });
            }
        }
        report.waiting_for_content_segments = waiting.len() as u64;
        report.uploaded_packs += round.restored_packs;
        report.uploaded_size_bytes += round.uploaded_bytes;
        if round.uploaded_bytes >= self.content_upload_budget_bytes() {
            report.content_budget_exhausted = true;
        }
        report.sealed_packs_waiting |= round.sealed_open_packs;
        self.collect_confirmation_packs(&round, report);
        Ok(progressed || round.staged_lost_repair)
    }

    fn admit_segment_placements(
        &self,
        round: &mut ContentPush<'_>,
        store_id: StoreId,
        device: &DeviceId,
        seq: u64,
    ) -> Result<(), SyncEngineError> {
        for (file, units) in self.vault.segment_version_units(device, seq)? {
            if !units.is_empty() {
                self.file_placement(round, store_id, file)?;
            }
        }
        Ok(())
    }

    fn file_placement(
        &self,
        round: &mut ContentPush<'_>,
        store_id: StoreId,
        file: FileId,
    ) -> Result<RemotePackPlacement, SyncEngineError> {
        if let Some(placement) = round.cache.file_placements.get(&file) {
            return Ok(placement.clone());
        }
        let all_units = self.vault.volume_file_units(file)?;
        let planned = self
            .placement_updates
            .lock()
            .map_err(|_| cipherfs::core::Error::Aborted)?
            .get(&file)
            .cloned();
        let cached = match planned {
            Some(placement) => Some(placement),
            None => self.vault.volume_placement(store_id, file)?,
        };
        let placement = self
            .store
            .prepare_file_placement(file, &all_units, cached.as_ref(), &round.locator_index)?
            .ok_or(ObjectStoreError::InvalidConfiguration(
                "Volume backend lost whole-file routing",
            ))?;
        if cached.as_ref() != Some(&placement) {
            self.placement_updates
                .lock()
                .map_err(|_| cipherfs::core::Error::Aborted)?
                .insert(file, placement.clone());
        }
        round.cache.file_placements.insert(file, placement.clone());
        Ok(placement)
    }

    fn route_staged_pack(
        &self,
        round: &mut ContentPush<'_>,
        preparation: &cipherfs::core::PreparedRemotePack,
    ) -> Result<Option<cipherfs::core::RemotePackPlacement>, SyncEngineError> {
        let Some(store) = self.store.volume_store_id() else {
            return Ok(None);
        };
        if let Some(file) = preparation.file {
            return self.file_placement(round, store, file).map(Some);
        }
        let mut file_bytes = BTreeMap::<FileId, u64>::new();
        for (hash, _, length) in &preparation.locator.units() {
            for file in self.vault.volume_unit_files(hash)? {
                *file_bytes.entry(file).or_default() += length;
            }
        }
        let Some((&preferred, _)) = file_bytes
            .iter()
            .max_by_key(|(file, bytes)| (*bytes, *file))
        else {
            return Ok(None);
        };
        let mut sets = BTreeMap::<RemotePackPlacement, (u64, FileId)>::new();
        let online = self.store.online_volume_ids()?.unwrap_or_default();
        for (&file, &bytes) in &file_bytes {
            if let Some(hint) = self.vault.volume_placement(store, file)?
                && hint.volume_ids.iter().all(|id| online.contains(id))
            {
                let entry = sets.entry(hint).or_insert((0, file));
                entry.0 += bytes;
            }
        }
        let preferred = sets
            .into_values()
            .max_by_key(|(bytes, _)| *bytes)
            .map_or(preferred, |(_, file)| file);
        let placement = self.file_placement(round, store, preferred)?;
        {
            let mut updates = self
                .placement_updates
                .lock()
                .map_err(|_| cipherfs::core::Error::Aborted)?;
            for file in file_bytes.into_keys() {
                if round.cache.file_placements.get(&file) != Some(&placement) {
                    round.cache.file_placements.insert(file, placement.clone());
                    updates.insert(file, placement.clone());
                }
            }
        }
        Ok(Some(placement))
    }

    fn metadata_confirmation_deficit(
        &self,
        source: SegmentRef,
        metadata: &BTreeMap<DeviceId, u64>,
    ) -> Result<Option<MetadataConfirmationDeficit>, SyncEngineError> {
        let offered = metadata.get(&source.device).copied().unwrap_or(0);
        if offered < source.seq {
            return Ok(Some(MetadataConfirmationDeficit {
                device: source.device.to_string(),
                required_sequence: source.seq,
                offered_sequence: offered,
                source_sequence: source.seq,
            }));
        }
        let required = self.vault.segment_delivery_frontier(source)?;
        Ok(required.into_iter().find_map(|p| {
            let offered = metadata.get(&p.device).copied().unwrap_or(0);
            (offered < p.seq).then(|| MetadataConfirmationDeficit {
                device: p.device.to_string(),
                required_sequence: p.seq,
                offered_sequence: offered,
                source_sequence: source.seq,
            })
        }))
    }

    fn confirm_source_metadata(
        &self,
        round: &mut ContentPush<'_>,
        source: SegmentRef,
        _metadata: &BTreeMap<DeviceId, u64>,
    ) -> Result<bool, SyncEngineError> {
        Ok(round
            .metadata_delivery_frontier
            .get(&source.device)
            .copied()
            .unwrap_or(0)
            >= source.seq)
    }

    /// Refill a missing volume replica from the same immutable pack identity.
    fn restore_pack_replicas(
        &self,
        round: &mut ContentPush<'_>,
        name: ObjectName,
        placement: &RemotePackPlacement,
    ) -> Result<bool, SyncEngineError> {
        if round.uploaded_bytes >= self.content_upload_budget_bytes()
            || self.upload_backlog_full(&round.store_id)?
            || self.vault.pack_waits_in_staging(name)?
        {
            return Ok(false);
        }
        if round.cache.repair_catalogues.is_none() {
            round.cache.repair_catalogues = Some(
                self.vault
                    .known_pack_locators()?
                    .into_iter()
                    .map(|locator| (locator.pack, locator))
                    .collect(),
            );
        }
        let Some(locator) = round
            .cache
            .repair_catalogues
            .as_ref()
            .and_then(|catalogues| catalogues.get(&name))
            .cloned()
        else {
            return Ok(false);
        };
        let Some(pack) = self.vault.published_pack_preparation(locator)? else {
            return Ok(false);
        };
        let bytes = match self.store.get(&name)? {
            Fetch::Found(bytes) => bytes,
            Fetch::NotArrived if self.vault.role()? == Role::Full => {
                let mut bytes = vec![0; pack.prepared.pack_id.length_bytes() as usize];
                for (hash, offset, length) in &pack.locator.units() {
                    let source = match self.vault.ciphertext_for_pack_repair(hash, *length) {
                        Ok(Some(source)) => source,
                        Ok(None) | Err(cipherfs::core::Error::ContentUnavailable) => {
                            return Ok(false);
                        }
                        Err(error) => return Err(error.into()),
                    };
                    let start = *offset as usize;
                    let end = (*offset + *length) as usize;
                    bytes[start..end].copy_from_slice(&source);
                }
                bytes
            }
            Fetch::NotArrived => return Ok(false),
        };
        if !name.matches_payload(&bytes) {
            return Err(ObjectStoreError::Integrity.into());
        }
        match self
            .store
            .put_prepared_pack(&pack, Some(placement), &mut bytes.as_slice())?
        {
            PutResult::Created => {
                round.uploaded_bytes += bytes.len() as u64;
                round.restored_packs += 1;
                self.record_upload(&round.store_id, name, true)?;
            }
            PutResult::Deferred | PutResult::Ignored => return Ok(false),
            PutResult::AlreadyPresent => (),
        }
        self.vault.mark_store_packs(&round.store_id, &[name])?;
        Ok(true)
    }

    /// Whether the store holds a unit, optionally requiring its complete signed
    /// catalogue and authentication cut before a content acknowledgment.
    fn unit_in_store(
        &self,
        round: &mut ContentPush<'_>,
        unit: &[u8; 32],
        placement: Option<&RemotePackPlacement>,
        metadata: Option<&BTreeMap<DeviceId, u64>>,
    ) -> Result<bool, SyncEngineError> {
        round.unit_blocker = None;
        round.unit_blocker_source = None;
        if metadata.is_none() && round.cache.present.contains(&(*unit, placement.cloned())) {
            return Ok(true);
        }
        // A fenced pack is not a location for a writer: a unit whose only
        // locations are fenced is uploaded again and is not confirmed by them.
        let mut locations = round.locator_index.locate_for_writer(unit)?;
        for location in &locations {
            if round.confirmation_packs.len() < 1024 {
                round.confirmation_packs.insert(location.pack);
            }
        }
        if locations.is_empty() {
            round.unit_blocker = Some("pack_locator_missing");
            // Confirmation backpressure: a waiting segment names a unit that
            // still sits in this device's open packs. Seal them now rather
            // than at their idle bound; the next round uploads them.
            if metadata.is_some()
                && !self.remote_pack_barrier
                && self.vault.seal_open_remote_packs_for(unit)?
            {
                round.sealed_open_packs = true;
            }
        }
        if let Some(metadata) = metadata {
            let mut confirmed = Vec::new();
            for location in locations {
                let Some(identity) = location.pack.pack_id() else {
                    round.unit_blocker.get_or_insert("pack_identity_missing");
                    continue;
                };
                let Some(source) = self.vault.pack_slot_publication(identity)? else {
                    round
                        .unit_blocker
                        .get_or_insert("pack_slot_publication_missing");
                    continue;
                };
                if self.confirm_source_metadata(round, source, metadata)? {
                    confirmed.push(location);
                } else {
                    round
                        .unit_blocker
                        .get_or_insert("pack_publication_metadata_pending");
                    round.unit_blocker_source.get_or_insert(source);
                }
            }
            locations = confirmed;
        }
        if let Some(placement) = placement {
            for location in locations {
                let key = (location.pack, placement.clone());
                if round.cache.confirmed_placements.contains(&key)
                    || !round.cache.absent_placements.contains(&key)
                        && (self
                            .store
                            .confirm_pack_placement(&location.pack, placement)?
                            || metadata.is_some()
                                && self.restore_pack_replicas(round, location.pack, placement)?)
                {
                    round.cache.confirmed_placements.insert(key);
                    if metadata.is_some() && !self.pack_upload_confirmed(round, &location.pack)? {
                        continue;
                    }
                    round.cache.present.insert((*unit, Some(placement.clone())));
                    return Ok(true);
                }
                round.cache.absent_placements.insert(key);
                round
                    .unit_blocker
                    .get_or_insert("pack_placement_incomplete");
            }
            if metadata.is_some() {
                round.staged_lost_repair |= self.vault.recover_lost_staged_unit(unit)?;
            }
            return Ok(false);
        }
        for location in &locations {
            if (round.cache.present_packs.contains(&location.pack)
                || self.vault.store_has_pack(&round.store_id, &location.pack)?)
                && (metadata.is_none() || self.pack_upload_confirmed(round, &location.pack)?)
            {
                if round.cache.present_packs.len() < 1024 {
                    round.cache.present_packs.insert(location.pack);
                }
                round.cache.present.insert((*unit, None));
                return Ok(true);
            }
        }
        for location in locations {
            if metadata.is_some() && round.cache.provider_pending_packs.contains(&location.pack) {
                continue;
            }
            if round.cache.absent_packs.contains(&location.pack) {
                round.unit_blocker.get_or_insert("pack_object_missing");
                continue;
            }
            let name = location.pack.to_string();
            let page = self.store.list(&name, None, 1)?;
            if page.entries.iter().any(|entry| entry.name == name) {
                self.vault
                    .mark_store_packs(&round.store_id, &[location.pack])?;
                if round.cache.present_packs.len() < 1024 {
                    round.cache.present_packs.insert(location.pack);
                }
                if metadata.is_some() && !self.pack_upload_confirmed(round, &location.pack)? {
                    continue;
                }
                round.cache.present.insert((*unit, None));
                return Ok(true);
            }
            round.unit_blocker.get_or_insert("pack_object_missing");
            round.cache.absent_packs.insert(location.pack);
        }
        if metadata.is_some() {
            round.staged_lost_repair |= self.vault.recover_lost_staged_unit(unit)?;
        }
        Ok(false)
    }

    fn upload_pack(
        &self,
        round: &mut ContentPush<'_>,
        pack: FinishedPack,
        report: &mut SyncReport,
    ) -> Result<(), SyncEngineError> {
        if round.uploaded_bytes >= self.content_upload_budget_bytes() {
            return Ok(());
        }
        let allowed = self.vault.unretired_units(
            &pack
                .locator
                .units()
                .iter()
                .map(|(hash, _, _)| *hash)
                .collect::<Vec<_>>(),
        )?;
        if allowed.len() != pack.locator.units().len()
            && self
                .vault
                .pack_slot_publication(pack.preparation.prepared.pack_id)?
                .is_none()
        {
            // Changing frozen bytes requires a new slot. The old object, if any,
            // remains subject to anchored physical collection.
            self.vault.cancel_remote_pack_upload(&pack.preparation)?;
            for (hash, offset, length) in &pack.locator.units() {
                if allowed.contains(hash) {
                    self.vault.append_remote_pack_unit(
                        *hash,
                        &pack.bytes[*offset as usize..(*offset + *length) as usize],
                    )?;
                }
            }
            return Ok(());
        }
        let placement = self.route_staged_pack(round, &pack.preparation)?;
        let put = self.store.put_prepared_pack(
            &pack.preparation,
            placement.as_ref(),
            &mut pack.bytes.as_slice(),
        )?;
        if put == PutResult::Deferred {
            round.deferred = true;
            return Ok(());
        }
        if round.confirmation_packs.len() < 1024 {
            round.confirmation_packs.insert(pack.name);
        }
        round.uploaded_bytes += pack.bytes.len() as u64;
        if round.uploaded_bytes >= self.content_upload_budget_bytes() {
            report.content_budget_exhausted = true;
        }
        self.record_upload(&round.store_id, pack.name, put == PutResult::Created)?;
        for (hash, _, _) in &pack.locator.units() {
            round.cache.present.insert((*hash, placement.clone()));
        }
        if put == PutResult::Created {
            report.uploaded_packs += 1;
            report.uploaded_size_bytes += pack.bytes.len() as u64;
        }
        // The put is durable; publication and completion follow in one batch.
        round.completed_uploads.push(pack.preparation);
        if round.completed_uploads.len() >= PACK_PUBLICATION_BATCH_MAX_COUNT {
            self.commit_pack_uploads(round)?;
        }
        Ok(())
    }
}
