//! Dumb stores of immutable, named ciphertext objects.
//!
//! A store only needs to create an object once, read it by name (ranges are
//! optional), list names by prefix and delete. No locks, conditional writes or
//! read-after-write visibility are required. Names commit to the length and
//! hash of their payload; a missing, short or mismatched payload is
//! [`Fetch::NotArrived`] and is retried later, never reported as corruption.

use super::cloud_folder::ReadClass;
use super::cloud_folder::read_gate::{PendingRead, ReadGate, ReadRequest};
use super::volumes::metrics::{self, CountedIo, Stage};
pub use cipherfs::core::index::ObjectName;
use cipherfs::core::index::store_layout::StoreLayout;
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static DIRECTORY_DELETE_ATTEMPTS: AtomicU64 = AtomicU64::new(0);

/// Directory-store DELETE calls since process startup, including absent keys
/// and failed attempts. This diagnostic is not a persisted deletion history.
pub fn directory_delete_attempts_count() -> u64 {
    DIRECTORY_DELETE_ATTEMPTS.load(Ordering::Relaxed)
}

/// Absolute ceiling for one object.
pub const MAX_OBJECT_SIZE_BYTES: u64 = 32 * 1024 * 1024;
/// Largest listing page.
pub const MAX_LIST_PAGE_ENTRIES: usize = 1000;

pub type ObjectStoreResult<T> = Result<T, ObjectStoreError>;

/// Space available for one complete file after reserve and outstanding preparations.
#[derive(Debug, Clone)]
pub struct VolumeAvailable {
    pub volume_id: cipherfs::core::StoreId,
    pub path: PathBuf,
    pub available_bytes: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ObjectStoreError {
    #[error(
        "file needs {required_length_bytes} ciphertext bytes; volume availability: {volumes:?}"
    )]
    VolumeCapacity {
        required_length_bytes: u64,
        volumes: Vec<VolumeAvailable>,
    },
    #[error("unsupported object store operation: {0}")]
    Unsupported(&'static str),
    #[error("invalid object store configuration: {0}")]
    InvalidConfiguration(&'static str),
    #[error("invalid object namespace: {0}")]
    InvalidNamespace(&'static str),
    #[error("object exceeds the {max_object_size_bytes} byte limit")]
    ObjectTooLarge { max_object_size_bytes: u64 },
    #[error("object payload does not match its name")]
    Integrity,
    #[error("content temporarily unavailable: cloud folder read timed out")]
    ContentUnavailable,
    #[error(
        "Authorize {program} in System Settings > Privacy & Security > Files and Folders (or Full Disk Access), or run CipherFS as a managed LaunchAgent service, then retry explicitly"
    )]
    AuthorizationRequired { program: String },
    #[error("object store I/O failed: {0}")]
    Io(#[from] io::Error),
    /// Fixed runtime credential failures; no provider or vendor text.
    #[error("object store credentials failed: {0}")]
    Credential(#[from] crate::sync::credentials::CredentialError),
    #[error("object transport failed: {0}")]
    Transport(&'static str),
    #[error("object transport returned HTTP {status_code}")]
    HttpStatus { status_code: u16 },
}

/// Result of reading a named object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetch {
    /// The complete payload, matching its name.
    Found(Vec<u8>),
    /// Missing, incomplete or not yet consistent; retry later.
    NotArrived,
}

/// Limits validated before any I/O.
#[derive(Debug, Clone, Copy)]
pub struct ObjectStoreLimits {
    pub max_object_size_bytes: u64,
}

impl Default for ObjectStoreLimits {
    fn default() -> Self {
        Self {
            max_object_size_bytes: MAX_OBJECT_SIZE_BYTES,
        }
    }
}

impl ObjectStoreLimits {
    pub(in crate::sync) fn validate(self) -> ObjectStoreResult<Self> {
        if self.max_object_size_bytes == 0 || self.max_object_size_bytes > MAX_OBJECT_SIZE_BYTES {
            return Err(ObjectStoreError::InvalidConfiguration(
                "max_object_size_bytes must be between 1 and 33554432",
            ));
        }
        Ok(self)
    }
}

/// One listed name; names that do not parse are returned as found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectEntry {
    pub name: String,
    pub size_bytes: u64,
}

/// One lexicographic page of names after an exclusive cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPage {
    pub entries: Vec<ObjectEntry>,
    /// Cursor for the next page; `None` when the listing is complete.
    pub next_after: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutResult {
    /// The object was created.
    Created,
    /// An object of that name already existed; nothing was written.
    AlreadyPresent,
    /// A peer could not accept the segment yet because it lacks earlier ones.
    Deferred,
    /// A peer ignored a segment on an abandoned closed-member chain.
    Ignored,
}

/// Upload confirmation supplied by the filesystem provider, never inferred
/// from local existence. Unknown and unsupported states cannot acknowledge data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadState {
    Uploaded,
    Uploading,
    Unknown,
    Unsupported,
}

/// Both immutable objects and the root descriptor need confirmation.
#[derive(Debug, Clone, Copy)]
pub enum UploadTarget<'a> {
    Object(&'a ObjectName),
    Descriptor,
}

/// Synchronous, bounded object transport. Run remote I/O on a blocking executor.
pub trait ObjectStore: Send + Sync {
    /// Open a separate transport using a device-local reclaimer reference.
    fn reclaimer_transport(
        &self,
        _reference: &cipherfs::core::storage::CredentialReference,
    ) -> ObjectStoreResult<std::sync::Arc<dyn ObjectStore>> {
        Err(ObjectStoreError::Unsupported(
            "reclaimer credentials for this store",
        ))
    }
    /// Path layout declared by this store's descriptor.
    fn layout(&self) -> ObjectStoreResult<StoreLayout> {
        Ok(StoreLayout::default())
    }
    /// A logical volume store requires explicit whole-file routing for content.
    fn volume_store_id(&self) -> Option<cipherfs::core::StoreId> {
        None
    }
    /// Current attached online identities. Ordinary stores perform no extra work.
    fn online_volume_ids(&self) -> ObjectStoreResult<Option<Vec<cipherfs::core::StoreId>>> {
        Ok(None)
    }
    /// Replicas a whole-file placement must name under the current topology.
    fn volume_copies(&self) -> ObjectStoreResult<Option<u8>> {
        Ok(None)
    }
    /// Online roots and checked identities, for local absent-disk administration.
    fn online_volume_paths(
        &self,
    ) -> ObjectStoreResult<Vec<(std::path::PathBuf, cipherfs::core::StoreId)>> {
        Ok(Vec::new())
    }
    /// Restore the immutable metadata union before accepting a changed online set.
    fn reconcile_volume_metadata(&self) -> ObjectStoreResult<()> {
        Err(ObjectStoreError::Unsupported(
            "volume metadata reconciliation",
        ))
    }
    /// Refresh cached volume topology at the start of a synchronization round.
    fn refresh_volume_topology(&self) -> ObjectStoreResult<()> {
        Ok(())
    }
    /// Select the complete replica set before staging any ciphertext of this file.
    /// The cache is only a hint; authenticated units and real disks determine placement.
    fn prepare_file_placement(
        &self,
        _file: cipherfs::core::FileId,
        _units: &[([u8; 32], u32)],
        _cached: Option<&cipherfs::core::RemotePackPlacement>,
        _locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        Ok(None)
    }
    /// Find a replica set holding the complete version without changing write placement.
    fn find_complete_version_placement(
        &self,
        _units: &[([u8; 32], u32)],
        _locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        Ok(None)
    }
    /// Exact positive confirmation of every required replica of a frozen pack.
    fn confirm_pack_placement(
        &self,
        _name: &ObjectName,
        _placement: &cipherfs::core::RemotePackPlacement,
    ) -> ObjectStoreResult<bool> {
        Err(ObjectStoreError::Unsupported(
            "whole-file replica confirmation",
        ))
    }
    /// Publish exact prepared bytes without losing their device-local routing.
    fn put_prepared_pack(
        &self,
        prepared: &cipherfs::core::PreparedRemotePack,
        placement: Option<&cipherfs::core::RemotePackPlacement>,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<PutResult> {
        if placement.is_some() {
            return Err(ObjectStoreError::Unsupported("whole-file pack routing"));
        }
        self.put(&prepared.locator.pack, payload)
    }
    /// Creation time when the backend can establish it; absence is unknown.
    fn object_created_at(
        &self,
        _name: &ObjectName,
    ) -> ObjectStoreResult<Option<std::time::SystemTime>> {
        Ok(None)
    }
    fn limits(&self) -> ObjectStoreLimits;
    fn requires_upload_confirmation(&self) -> bool {
        false
    }
    fn upload_state(&self, _target: UploadTarget<'_>) -> ObjectStoreResult<UploadState> {
        Ok(UploadState::Unsupported)
    }
    /// Publish an existing object's identical bytes again under its unchanged
    /// name, as a fresh file a sync provider must pick up. The name is never
    /// absent meanwhile. `Ok(false)`: the object is gone or its bytes no
    /// longer match its name, and nothing was written.
    fn recreate_object(&self, _name: &ObjectName) -> ObjectStoreResult<bool> {
        Err(ObjectStoreError::Unsupported("object re-creation"))
    }
    /// Confirm the descriptor and every existing content/metadata object through
    /// the provider. Unknown states never acknowledge data. Directory backends
    /// may stream a single traversal instead of repeatedly collecting list pages.
    fn uploads_confirmed(&self) -> ObjectStoreResult<bool> {
        super::cloud_folder::check_uploads(self)
    }
    /// Last known transport availability for foreground content reads.
    /// A false value is recoverable; background exchanges still probe the store.
    /// This method must perform no I/O or wait for an in-flight probe.
    fn content_available(&self) -> bool {
        true
    }
    /// Permanently stopped transports can be removed from content sources.
    /// Temporary unavailability must not return true here.
    fn is_closed(&self) -> bool {
        false
    }
    /// A transport with cancellation state returns a fresh owner context.
    /// Stateless stores can return None and share their original Arc.
    fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
        None
    }
    /// Cancel owned network work before shutdown joins its blocking workers.
    fn cancel_pending(&self) {}
    /// Create `name` from the payload, or do nothing if the name exists.
    /// A payload that does not match a hash-bearing name is rejected.
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult>;
    /// Read a complete object.
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch>;
    /// Stream a complete object to `output`, returning whether it matches its
    /// name. On `false` or error discard the partial output. Implementations
    /// must use bounded buffers; a collecting `get` is not a valid fallback.
    fn get_to_writer(
        &self,
        _name: &ObjectName,
        _output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        Err(ObjectStoreError::Unsupported("streaming object reads"))
    }
    /// Read `length_bytes` at `offset_bytes`; stores without range support
    /// read the whole object. A range cannot be checked against the name's
    /// hash, only its length: an object shorter or longer than its name says
    /// is `NotArrived`. Readers verify the bytes they asked for themselves.
    fn get_range(
        &self,
        name: &ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        match self.get(name)? {
            Fetch::Found(payload) => Ok(slice_range(&payload, offset_bytes, length_bytes)),
            Fetch::NotArrived => Ok(Fetch::NotArrived),
        }
    }
    /// Whether the store answers that no object of this name exists. An
    /// object of the wrong length exists; [`Fetch::NotArrived`] does not tell
    /// the two apart. A store that cannot tell answers `false`.
    fn confirms_absent(&self, _name: &ObjectName) -> ObjectStoreResult<bool> {
        Ok(false)
    }
    /// Names starting with `prefix`, strictly after `after`, in order.
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage>;
    /// Remove an object; a missing name is not an error.
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()>;
    /// Remove an index container that a wider container of the same author
    /// duplicates. It removes no unique bytes, so a wrapper that fences
    /// deletion (the production profile) forwards it; the store itself may
    /// still refuse, as S3 writer credentials do.
    fn delete_duplicate_index_container(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.delete(name)
    }
    /// Whether `get_range` reads only the requested bytes.
    fn supports_range(&self) -> bool {
        false
    }
    /// Opportunistically prepare an immutable content object for a later read.
    /// This must return immediately, retain no body or owner/database lease,
    /// and leave capacity for foreground reads. Errors belong to the later
    /// authenticated read. Backends without such a facility do nothing.
    fn prefetch_content(&self, _name: &ObjectName) {}
    /// Whether this transport persists content as well as metadata offers.
    /// Content confirmation advances independently of the index-offer cursor.
    fn carries_content(&self) -> bool {
        true
    }
    /// Read the store descriptor `cipherfs-store.json` at the store root;
    /// `Ok(None)` when it is absent. Transports without a store root (peers)
    /// keep the default `Unsupported`, and the descriptor check is skipped.
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        Err(ObjectStoreError::Unsupported("store descriptor"))
    }
    /// Create the descriptor unless one exists; an existing one is never
    /// replaced (`AlreadyPresent`), and the caller reads it back.
    fn create_descriptor(&self, _bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        Err(ObjectStoreError::Unsupported("store descriptor"))
    }
    /// How this store holds the index: one object per segment, or containers.
    fn index_layout(&self) -> IndexLayout {
        IndexLayout::Containers
    }
    /// Size at which a container of this store is sealed.
    fn index_container_target_bytes(&self) -> u64 {
        DEFAULT_INDEX_CONTAINER_TARGET_BYTES
    }
    /// Whether unsealed tail files can be appended to in place.
    fn index_appendable(&self) -> bool {
        false
    }
    /// Append the segments after the store's contiguous prefix of `device`, up
    /// to `through_seq`, asking `segment` for the bytes of each sequence in
    /// order until it returns `None`. Full tails are sealed under their
    /// content name. `return_start` names a verified returning chain's first
    /// sequence; an older open tail is sealed before that chain starts.
    fn append_index(
        &self,
        _device: &cipherfs::core::index::DeviceId,
        _through_seq: u64,
        _return_start: Option<u64>,
        _segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        Err(ObjectStoreError::Unsupported("index tail append"))
    }
    /// Append after an independently verified checkpoint held by this store.
    fn append_index_after_checkpoint(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        _compacted_through: u64,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        self.append_index(device, through_seq, return_start, segment)
    }
    /// Unsealed tail files, one per author and first sequence.
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<IndexTail>> {
        Ok(Vec::new())
    }
    /// The whole current content of a tail file.
    fn read_index_tail(&self, _tail: &IndexTail) -> ObjectStoreResult<Fetch> {
        Ok(Fetch::NotArrived)
    }
}

/// How a store holds index segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexLayout {
    /// One object per segment.
    Segments,
    /// Consecutive segments of one author in containers and tail files.
    Containers,
}

/// Container target of a store that does not choose its own.
pub const DEFAULT_INDEX_CONTAINER_TARGET_BYTES: u64 = 4 * 1024 * 1024;

/// One unsealed tail file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexTail {
    pub device: cipherfs::core::index::DeviceId,
    pub first_seq: u64,
    pub size_bytes: u64,
}

/// What one [`ObjectStore::append_index`] call did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexAppendReport {
    /// Greatest sequence the store now holds contiguously.
    pub stored_through_seq: u64,
    pub appended_segments_count: u64,
    pub appended_bytes: u64,
    /// Containers sealed by this call.
    pub sealed: Vec<ObjectName>,
    /// The tail file left open, if any.
    pub tail: Option<IndexTail>,
}

pub use cipherfs::core::format::STORE_DESCRIPTOR_NAME;

/// Top-level namespaces of object names. A store
/// with any entry below one of them holds objects.
pub const OBJECT_NAMESPACES: [&str; 7] = ["s/", "i/", "p/", "r/", "c/", "k/", "a/"];

/// Whether `name` can be a relative object path: non-empty components of
/// lower-case letters, digits, `.` and `-` that do not start with `.`.
/// Anything else in a store (upper case, spaces, hidden files) is not an
/// object and listings ignore it.
pub(in crate::sync) fn is_object_path(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.split('/').all(|component| {
            !component.is_empty()
                && !component.starts_with('.')
                && component.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'.'
                        || byte == b'-'
                })
        })
}

fn slice_range(payload: &[u8], offset_bytes: u64, length_bytes: u64) -> Fetch {
    let Some(end) = offset_bytes.checked_add(length_bytes) else {
        return Fetch::NotArrived;
    };
    if end > payload.len() as u64 {
        return Fetch::NotArrived;
    }
    Fetch::Found(payload[offset_bytes as usize..end as usize].to_vec())
}

pub(crate) fn validate_page_size(page_size: usize) -> ObjectStoreResult<()> {
    if page_size == 0 || page_size > MAX_LIST_PAGE_ENTRIES {
        return Err(ObjectStoreError::InvalidConfiguration(
            "list page size must be between 1 and 1000",
        ));
    }
    Ok(())
}

/// A payload is usable only when it matches the name's hash and length.
pub(in crate::sync) fn verify_fetched(name: &ObjectName, payload: Vec<u8>) -> Fetch {
    if name.matches_payload(&payload) {
        Fetch::Found(payload)
    } else {
        Fetch::NotArrived
    }
}

/// Copy and authenticate without retaining the object's body in memory.
pub(in crate::sync) fn copy_fetched(
    name: &ObjectName,
    input: &mut dyn Read,
    output: &mut dyn Write,
    limits: ObjectStoreLimits,
) -> ObjectStoreResult<bool> {
    let mut buffer = [0; 64 * 1024];
    let mut digest = blake3::Hasher::new();
    let mut length_bytes = 0u64;
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        length_bytes += count as u64;
        if length_bytes > limits.max_object_size_bytes {
            return Err(ObjectStoreError::ObjectTooLarge {
                max_object_size_bytes: limits.max_object_size_bytes,
            });
        }
        digest.update(&buffer[..count]);
        output.write_all(&buffer[..count])?;
    }
    Ok(name
        .expected_content()
        .is_none_or(|(hash, len)| length_bytes == len && digest.finalize().as_bytes() == &hash))
}

/// Read a payload up to the limit and check it against its name.
pub(in crate::sync) fn read_payload(
    name: &ObjectName,
    payload: &mut dyn Read,
    limits: ObjectStoreLimits,
) -> ObjectStoreResult<Vec<u8>> {
    let mut bytes = Vec::new();
    payload
        .take(limits.max_object_size_bytes + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limits.max_object_size_bytes {
        return Err(ObjectStoreError::ObjectTooLarge {
            max_object_size_bytes: limits.max_object_size_bytes,
        });
    }
    if !name.matches_payload(&bytes) {
        return Err(ObjectStoreError::Integrity);
    }
    Ok(bytes)
}

/// Objects as files below a root, such as a folder synced by a cloud client.
///
/// Names map to relative paths. Writes go to `tmp/` and are published without
/// replacement, so a name never appears partially written. macOS cloud folders
/// use exclusive rename because providers may not track hard-link deletions.
#[derive(Clone)]
pub struct DirectoryObjectStore {
    root: PathBuf,
    layout_cache: Arc<std::sync::Mutex<Option<StoreLayout>>>,
    limits: ObjectStoreLimits,
    cloud_folder: bool,
    read_timeout: std::time::Duration,
    cancelled: Arc<AtomicBool>,
    authorization_denied: Arc<std::sync::atomic::AtomicBool>,
    read_gate: Arc<ReadGate>,
    filesystem_device_id: Option<u64>,
    volume_metrics: Option<Arc<metrics::VolumeMetrics>>,
    index_target_bytes: Option<u64>,
    index_appendable: Arc<std::sync::OnceLock<bool>>,
    #[cfg(test)]
    read_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

const TEMPORARY_DIRECTORY: &str = "tmp";

const EXCLUSIVE_TAIL_RENAME_REQUIRED: &str =
    "directory stores require index-tail rename without replacement";

fn probe_tail_rename(
    directory: &Path,
    rename_tail: impl Fn(&Path, &Path) -> io::Result<()>,
) -> ObjectStoreResult<()> {
    let probe = tempfile::Builder::new()
        .prefix(".index-tail-rename-")
        .tempdir_in(directory)?;
    let source = probe.path().join("open");
    let occupied = probe.path().join("occupied");
    let destination = probe.path().join("sealed");
    std::fs::write(&source, b"source")?;
    std::fs::write(&occupied, b"existing")?;
    match rename_tail(&source, &occupied) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error)
            if !matches!(
                error.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) =>
        {
            return Err(error.into());
        }
        _ => {
            return Err(ObjectStoreError::Unsupported(
                EXCLUSIVE_TAIL_RENAME_REQUIRED,
            ));
        }
    }
    if std::fs::read(&occupied)? != b"existing" || std::fs::read(&source)? != b"source" {
        return Err(ObjectStoreError::Unsupported(
            EXCLUSIVE_TAIL_RENAME_REQUIRED,
        ));
    }
    rename_tail(&source, &destination).map_err(|error| match error.kind() {
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput => {
            ObjectStoreError::Unsupported(EXCLUSIVE_TAIL_RENAME_REQUIRED)
        }
        _ => error.into(),
    })?;
    if source.try_exists()? || std::fs::read(&destination)? != b"source" {
        return Err(ObjectStoreError::Unsupported(
            EXCLUSIVE_TAIL_RENAME_REQUIRED,
        ));
    }
    Ok(())
}

/// Probe a store root once per process. Background rounds reopen their store
/// every few seconds, and each probe writes files that a cloud folder's client
/// would observe. Only success is remembered, so a failure is retried.
///
/// This assumes that a mounted filesystem keeps its rename semantics. Another
/// device mounted at the same path is probed again; a replacement that reports
/// the same device id is not, nor is any replacement where no id is available.
fn probe_tail_rename_once(
    root: &Path,
    filesystem_device_id: Option<u64>,
    probe: impl FnOnce() -> ObjectStoreResult<()>,
) -> ObjectStoreResult<()> {
    static PROBED: std::sync::Mutex<BTreeMap<PathBuf, Option<u64>>> =
        std::sync::Mutex::new(BTreeMap::new());
    let probed = || {
        PROBED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    // Some filesystems cannot canonicalize a path; probe those every time.
    let Ok(root) = root.canonicalize() else {
        return probe();
    };
    if probed().get(&root) == Some(&filesystem_device_id) {
        return Ok(());
    }
    // The lock is not held here: a stalled directory must not block others.
    probe()?;
    probed().insert(root, filesystem_device_id);
    Ok(())
}

/// Create `directory` and its missing ancestors below an existing store root,
/// never the root itself. A root that disappeared, such as a volume directory
/// on a disk that was unmounted, stays absent instead of being re-created on
/// whatever filesystem is underneath.
fn create_below_root(root: &Path, directory: &Path) -> io::Result<()> {
    let relative = directory
        .strip_prefix(root)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path outside the store root"))?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        match std::fs::create_dir(&current) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

impl DirectoryObjectStore {
    pub(crate) fn with_cancellation(mut self, cancelled: Arc<AtomicBool>) -> Self {
        self.cancelled = cancelled;
        self
    }

    pub(crate) fn with_volume_metrics(
        mut self,
        vault: cipherfs::core::index::VaultId,
        store: cipherfs::core::StoreId,
        volume: cipherfs::core::StoreId,
    ) -> Self {
        self.volume_metrics = metrics::register(vault, store, volume, self.filesystem_device_id);
        self
    }

    fn volume_stage(name: &ObjectName, write: bool) -> Stage {
        match (Self::read_class(name), write) {
            (ReadClass::Content, false) => Stage::ContentRead,
            (ReadClass::Content, true) => Stage::ContentWrite,
            (ReadClass::Metadata, false) => Stage::MetadataRead,
            (ReadClass::Metadata, true) => Stage::MetadataWrite,
        }
    }
    fn volume_counter(
        &self,
        stage: Stage,
    ) -> Option<&cipherfs::core::performance::OperationMetrics> {
        self.volume_metrics
            .as_ref()
            .map(|metrics| metrics.operation(stage))
    }

    fn read_class(name: &ObjectName) -> ReadClass {
        match name {
            ObjectName::Pack { .. } => ReadClass::Content,
            _ => ReadClass::Metadata,
        }
    }

    /// Open an existing writable directory with support for exclusive tail sealing.
    pub fn open(root: impl AsRef<Path>, limits: ObjectStoreLimits) -> ObjectStoreResult<Self> {
        if !super::index_tail::EXCLUSIVE_TAIL_RENAME_AVAILABLE {
            return Err(ObjectStoreError::Unsupported(
                EXCLUSIVE_TAIL_RENAME_REQUIRED,
            ));
        }
        Self::open_with_tail_rename(root.as_ref(), limits, super::index_tail::rename_index_tail)
    }

    fn open_with_tail_rename(
        root: &Path,
        limits: ObjectStoreLimits,
        rename_tail: impl Fn(&Path, &Path) -> io::Result<()>,
    ) -> ObjectStoreResult<Self> {
        let limits = limits.validate()?;
        let root = root.to_path_buf();
        let metadata = std::fs::metadata(&root).map_err(super::cloud_folder::directory_io_error)?;
        if !metadata.is_dir() {
            return Err(ObjectStoreError::InvalidConfiguration(
                "object root must be an existing directory",
            ));
        }
        #[cfg(unix)]
        let filesystem_device_id = {
            use std::os::unix::fs::MetadataExt;
            Some(metadata.dev())
        };
        #[cfg(not(unix))]
        let filesystem_device_id = None;
        let temporary = root.join(TEMPORARY_DIRECTORY);
        std::fs::create_dir_all(&temporary).map_err(super::cloud_folder::directory_io_error)?;
        probe_tail_rename_once(&root, filesystem_device_id, || {
            probe_tail_rename(&temporary, rename_tail)
        })?;
        let mut location = cipherfs::core::storage::StoreLocation::Directory {
            path: root.clone(),
            cloud_folder: false,
        };
        location.detect_cloud_folder();
        let cloud_folder = location.is_cloud_folder() || super::cloud_folder::is_cloud_item(&root);
        if cloud_folder {
            super::cloud_folder::release_register_root(&root);
        }
        Ok(Self {
            root,
            layout_cache: Arc::default(),
            limits,
            cloud_folder,
            filesystem_device_id,
            volume_metrics: None,
            index_target_bytes: None,
            index_appendable: Arc::default(),
            // Leave time for caller-side lookup and error propagation inside
            // the 20-second foreground acceptance budget.
            read_timeout: std::time::Duration::from_secs(15),
            cancelled: Arc::default(),
            authorization_denied: Arc::default(),
            read_gate: Arc::default(),
            #[cfg(test)]
            read_hook: None,
        })
    }

    fn path(&self, name: &ObjectName) -> ObjectStoreResult<PathBuf> {
        let physical = self
            .layout()?
            .path_of(&name.to_string())
            .ok_or(ObjectStoreError::Integrity)?;
        let mut path = self.root.clone();
        for component in physical.split('/') {
            path.push(component);
        }
        Ok(path)
    }

    fn publish(&self, temporary: &Path, destination: &Path) -> ObjectStoreResult<PutResult> {
        #[cfg(target_os = "macos")]
        let result = if self.cloud_folder {
            // File Provider accepted hard-link publication but failed to propagate
            // unlink in the OneDrive acceptance test. Never fall back to hard links
            // if exclusive rename is unavailable, and never replace an existing name.
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                temporary,
                rustix::fs::CWD,
                destination,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(io::Error::from)
        } else {
            std::fs::hard_link(temporary, destination)
        };
        #[cfg(not(target_os = "macos"))]
        let result = std::fs::hard_link(temporary, destination);
        match result {
            Ok(()) => Ok(PutResult::Created),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Ok(PutResult::AlreadyPresent)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Visit each physical object once, keeping only a bounded upload batch.
    fn visit_upload_objects(
        &self,
        directory: &Path,
        relative: &str,
        visitor: &mut impl FnMut(ObjectName) -> ObjectStoreResult<bool>,
    ) -> ObjectStoreResult<bool> {
        self.check_authorization()?;
        for entry in
            std::fs::read_dir(directory).map_err(super::cloud_folder::directory_io_error)?
        {
            self.check_authorization()?;
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with('.')
                || (relative.is_empty()
                    && (name == TEMPORARY_DIRECTORY
                        || name == STORE_DESCRIPTOR_NAME
                        || name == "a"))
            {
                continue;
            }
            let relative = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                if !self.visit_upload_objects(&entry.path(), &relative, visitor)? {
                    return Ok(false);
                }
            } else if metadata.is_file() {
                if let Some(name_text) = self.layout()?.name_of(&relative) {
                    if let Ok(name) = ObjectName::parse_checked(&name_text) {
                        // Audit publication has an independent exact-object barrier.
                        if !matches!(name, ObjectName::AuditSegment { .. }) && !visitor(name)? {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        Ok(true)
    }

    fn confirm_upload_batch(&self, names: Vec<ObjectName>) -> ObjectStoreResult<bool> {
        self.read_io(ReadClass::Metadata, move |store| {
            for name in names {
                store.check_authorization()?;
                // The whole-store walk also sees other devices' objects, which
                // the user may keep offline; the reconciler covers own ones.
                if super::cloud_folder::native_upload_state(&store.path(&name)?)?
                    != UploadState::Uploaded
                {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }

    /// Append to `output`, in lexical order, the object names below
    /// `directory` (relative path `relative`) that start with `prefix` and
    /// sort after `after`, stopping once `output` holds `limit` names.
    ///
    /// Each directory's entries are visited in the order of their complete
    /// names, a subdirectory keyed as `name/`. Every name below a
    /// subdirectory starts with that key and no sibling name extends it, so
    /// the depth-first walk yields names already sorted and may stop early.
    /// A subdirectory that cannot hold a selected name is never opened, so a
    /// page costs the directories on its path plus the page, not the store.
    fn collect_page(
        &self,
        directory: &Path,
        relative: &str,
        layout: StoreLayout,
        selection: &ListSelection<'_>,
        output: &mut Vec<(String, u64)>,
    ) -> ObjectStoreResult<()> {
        self.check_authorization()?;
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let mut children = Vec::new();
        for entry in entries {
            self.check_authorization()?;
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if is_reserved_listing_name(relative, &name) {
                continue;
            }
            let path = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            // Neither kind follows a symbolic link, as before.
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                let key = format!("{path}/");
                if is_object_path(&path) && selection.may_descend(&key) {
                    children.push((key, true, entry));
                }
            } else if file_type.is_file() && is_object_path(&path) && selection.selects(&path) {
                children.push((path, false, entry));
            }
        }
        children.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        for (key, is_directory, entry) in children {
            if output.len() >= selection.limit {
                break;
            }
            if is_directory {
                let relative = &key[..key.len() - 1];
                self.collect_page(&entry.path(), relative, layout, selection, output)?;
                continue;
            }
            self.check_authorization()?;
            match entry.metadata() {
                Ok(metadata) if metadata.is_file() => {
                    if let Some(name) = layout.name_of(&key) {
                        output.push((name, metadata.len()));
                    }
                }
                Ok(_) => {}
                // Deleted since the directory was read: not listed.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    /// The previous exhaustive walk: every object name below `directory`,
    /// unsorted. Kept as the reference the paged walk must agree with.
    #[cfg(test)]
    fn collect_all(
        &self,
        directory: &Path,
        relative: &str,
        output: &mut Vec<(String, u64)>,
    ) -> ObjectStoreResult<()> {
        self.check_authorization()?;
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            self.check_authorization()?;
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if is_reserved_listing_name(relative, &name) {
                continue;
            }
            let path = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                self.collect_all(&entry.path(), &path, output)?;
            } else if metadata.is_file() && is_object_path(&path) {
                output.push((path, metadata.len()));
            }
        }
        Ok(())
    }

    /// The previous listing strategy: walk the whole subtree, then filter,
    /// sort and truncate.
    #[cfg(test)]
    fn list_exhaustive(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        validate_page_size(page_size)?;
        let layout = self.layout()?;
        let physical_prefix = layout.path_prefix_of(prefix);
        let (directory, base) = self.listing_base(&physical_prefix)?;
        let mut found = Vec::new();
        self.collect_all(&directory, base, &mut found)?;
        found = found
            .into_iter()
            .filter_map(|(path, size)| layout.name_of(&path).map(|name| (name, size)))
            .collect();
        found.retain(|(name, _)| {
            name.starts_with(prefix) && after.is_none_or(|after| name.as_str() > after)
        });
        found.sort();
        Ok(object_page(found, page_size))
    }

    /// The deepest directory `prefix` fully names, and its relative path.
    fn listing_base<'a>(&self, prefix: &'a str) -> ObjectStoreResult<(PathBuf, &'a str)> {
        let base = prefix
            .rsplit_once('/')
            .map_or("", |(directory, _)| directory);
        let mut directory = self.root.clone();
        for component in base.split('/').filter(|component| !component.is_empty()) {
            if component == "." || component == ".." {
                return Err(ObjectStoreError::InvalidNamespace("invalid list prefix"));
            }
            directory.push(component);
        }
        Ok((directory, base))
    }
}

/// Root entries of a directory store that are never objects, and hidden names
/// anywhere.
fn is_reserved_listing_name(relative: &str, name: &str) -> bool {
    name.starts_with('.')
        || (relative.is_empty()
            && (name == TEMPORARY_DIRECTORY
                || name == STORE_DESCRIPTOR_NAME
                || name == "format-vectors"
                || name == "development"
                || name == cipherfs::core::format::DECRYPTOR_FILE
                || name == cipherfs::core::format::STREAM_DECRYPTOR_FILE
                || name == "cipherfs.proto"
                || name == cipherfs::core::storage::volume_descriptor::VOLUME_DESCRIPTOR_NAME))
}

/// The names one listing page selects, and how many it gathers (one more
/// than the page, to know whether another page follows).
pub(in crate::sync) struct ListSelection<'a> {
    /// Store-path prefix equivalent to `name_prefix`.
    pub(in crate::sync) prefix: &'a str,
    /// Store-path cursor when the cursor shape has an exact ordered mapping.
    pub(in crate::sync) after: Option<&'a str>,
    /// Object-name prefix selected by the caller.
    pub(in crate::sync) name_prefix: &'a str,
    /// Object-name cursor selected by the caller.
    pub(in crate::sync) name_after: Option<&'a str>,
    /// Layout used to turn listed paths back into object names.
    pub(in crate::sync) layout: StoreLayout,
    pub(in crate::sync) limit: usize,
}

impl ListSelection<'_> {
    /// Whether `name` itself is selected.
    pub(in crate::sync) fn selects(&self, name: &str) -> bool {
        self.layout.name_of(name).is_some_and(|object_name| {
            object_name.starts_with(self.name_prefix)
                && self
                    .name_after
                    .is_none_or(|after| object_name.as_str() > after)
        })
    }

    /// Whether a directory whose names all start with `key` (its relative
    /// path plus `/`) can hold a selected name: one of `key` and the prefix
    /// starts with the other, and some name starting with `key` sorts after
    /// the cursor, which holds exactly when the cursor sorts before `key` or
    /// itself starts with `key`.
    pub(in crate::sync) fn may_descend(&self, key: &str) -> bool {
        (key.starts_with(self.prefix) || self.prefix.starts_with(key))
            && self
                .after
                .is_none_or(|after| after < key || after.starts_with(key))
    }
}

/// Map only canonical names and the segment cursor form built by this crate
/// to a path cursor. Other caller-provided cursors still filter by name, since
/// a truncated cursor can sort differently once a shard slash is inserted.
pub(in crate::sync) fn path_cursor_after(layout: StoreLayout, cursor: &str) -> Option<String> {
    if ObjectName::parse(cursor).is_some() {
        return Some(layout.path_prefix_of(cursor));
    }
    let parts: Vec<&str> = cursor.split('/').collect();
    if parts.len() != 4 || parts[0] != "i" {
        return None;
    }
    let shard = parts[2];
    let file = parts[3];
    let sequence = file.strip_suffix('~')?;
    if sequence.len() != 16
        || !sequence.bytes().all(|byte| byte.is_ascii_hexdigit())
        || shard != &sequence[..13]
    {
        return None;
    }
    Some(layout.path_prefix_of(cursor))
}

/// The first `page_size` of `found` (sorted, at most one more), with the
/// cursor of the next page when more follow.
fn object_page(mut found: Vec<(String, u64)>, page_size: usize) -> ObjectPage {
    let has_more = found.len() > page_size;
    found.truncate(page_size);
    let next_after = if has_more {
        found.last().map(|(name, _)| name.clone())
    } else {
        None
    };
    ObjectPage {
        entries: found
            .into_iter()
            .map(|(name, size_bytes)| ObjectEntry { name, size_bytes })
            .collect(),
        next_after,
    }
}

impl DirectoryObjectStore {
    fn put_direct(
        &self,
        name: &ObjectName,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<PutResult> {
        let bytes = read_payload(name, payload, self.limits)?;
        let destination = self.path(name)?;
        if destination.exists() {
            return Ok(PutResult::AlreadyPresent);
        }
        if let Some(parent) = destination.parent() {
            create_below_root(&self.root, parent)?;
        }
        let temporary = self
            .root
            .join(TEMPORARY_DIRECTORY)
            .join(uuid::Uuid::new_v4().to_string());
        let result = (|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            CountedIo(
                &mut file,
                self.volume_counter(Self::volume_stage(name, true)),
            )
            .write_all(&bytes)?;
            metrics::observe(&self.volume_metrics, Stage::Fsync, || file.sync_all())?;
            drop(file);
            self.publish(&temporary, &destination)
        })();
        let _ = std::fs::remove_file(&temporary);
        let result = result?;
        if let Some(parent) = destination.parent() {
            let _ = metrics::observe(&self.volume_metrics, Stage::Fsync, || {
                cipherfs::core::storage::sync_directory(parent)
            });
        }
        Ok(result)
    }

    /// Write `bytes` (already verified against `name`) to a fresh file in
    /// `tmp/` and atomically rename it over the existing canonical file.
    fn recreate_direct(&self, name: &ObjectName, bytes: &[u8]) -> ObjectStoreResult<bool> {
        let destination = self.path(name)?;
        if !destination.is_file() {
            return Ok(false);
        }
        let temporary = self
            .root
            .join(TEMPORARY_DIRECTORY)
            .join(uuid::Uuid::new_v4().to_string());
        let result = (|| -> ObjectStoreResult<bool> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            CountedIo(
                &mut file,
                self.volume_counter(Self::volume_stage(name, true)),
            )
            .write_all(bytes)?;
            metrics::observe(&self.volume_metrics, Stage::Fsync, || file.sync_all())?;
            drop(file);
            // Never resurrect an object deleted since it was read.
            if !destination.is_file() {
                return Ok(false);
            }
            std::fs::rename(&temporary, &destination)?;
            Ok(true)
        })();
        let _ = std::fs::remove_file(&temporary);
        let replaced = result?;
        if replaced {
            if let Some(parent) = destination.parent() {
                let _ = metrics::observe(&self.volume_metrics, Stage::Fsync, || {
                    cipherfs::core::storage::sync_directory(parent)
                });
            }
        }
        Ok(replaced)
    }

    fn get_direct(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        let path = self.path(name)?;
        super::cloud_folder::coordinated_read(&path, self.cloud_folder, |path| {
            let file = match std::fs::File::open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Ok(Fetch::NotArrived);
                }
                Err(error) => return Err(error.into()),
            };
            if matches!(name, ObjectName::SegmentContainer { .. }) {
                super::index_tail::wait_for_index_writer(&file)?;
            }
            let mut payload = Vec::new();
            CountedIo(
                file.take(self.limits.max_object_size_bytes + 1),
                self.volume_counter(Self::volume_stage(name, false)),
            )
            .read_to_end(&mut payload)?;
            Ok(verify_fetched(name, payload))
        })
    }

    fn get_to_writer_direct(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        let path = self.path(name)?;
        super::cloud_folder::coordinated_read(&path, self.cloud_folder, |path| {
            let mut file = match std::fs::File::open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error.into()),
            };
            if matches!(name, ObjectName::SegmentContainer { .. }) {
                super::index_tail::wait_for_index_writer(&file)?;
            }
            copy_fetched(
                name,
                &mut CountedIo(
                    &mut file,
                    self.volume_counter(Self::volume_stage(name, false)),
                ),
                output,
                self.limits,
            )
        })
    }

    fn get_range_direct(
        &self,
        name: &ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        let path = self.path(name)?;
        super::cloud_folder::coordinated_read(&path, self.cloud_folder, |path| {
            let mut file = match std::fs::File::open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Ok(Fetch::NotArrived);
                }
                Err(error) => return Err(error.into()),
            };
            if matches!(name, ObjectName::SegmentContainer { .. }) {
                super::index_tail::wait_for_index_writer(&file)?;
            }
            let expected = name.expected_content().map(|(_, len)| len);
            let actual = file.metadata()?.len();
            let end = offset_bytes.checked_add(length_bytes);
            if expected.is_some_and(|len| len != actual) || end.is_none_or(|end| end > actual) {
                return Ok(Fetch::NotArrived);
            }
            if length_bytes > self.limits.max_object_size_bytes {
                return Err(ObjectStoreError::ObjectTooLarge {
                    max_object_size_bytes: self.limits.max_object_size_bytes,
                });
            }
            file.seek(SeekFrom::Start(offset_bytes))?;
            let mut payload = vec![0u8; length_bytes as usize];
            match CountedIo(
                &mut file,
                self.volume_counter(Self::volume_stage(name, false)),
            )
            .read_exact(&mut payload)
            {
                Ok(()) => Ok(Fetch::Found(payload)),
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(Fetch::NotArrived),
                Err(error) => Err(error.into()),
            }
        })
    }

    fn list_direct(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        validate_page_size(page_size)?;
        let layout = self.layout()?;
        let path_prefix = layout.path_prefix_of(prefix);
        let path_after = after.and_then(|cursor| path_cursor_after(layout, cursor));
        // Walk only below the deepest directory the prefix fully names, in
        // name order, and only until one name past the page is known.
        let (directory, base) = self.listing_base(&path_prefix)?;
        let selection = ListSelection {
            prefix: &path_prefix,
            after: path_after.as_deref(),
            name_prefix: prefix,
            name_after: after,
            layout,
            limit: page_size + 1,
        };
        let mut found = Vec::new();
        self.collect_page(&directory, base, layout, &selection, &mut found)?;
        Ok(object_page(found, page_size))
    }

    fn delete_direct(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        match std::fs::remove_file(self.path(name)?) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn read_descriptor_direct(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        let path = self.root.join(STORE_DESCRIPTOR_NAME);
        super::cloud_folder::coordinated_read(&path, self.cloud_folder, |path| {
            let file = match std::fs::File::open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            let mut bytes = Vec::new();
            CountedIo(
                file.take(
                    cipherfs::core::format::store_descriptor::MAX_STORE_DESCRIPTOR_BYTES as u64 + 1,
                ),
                self.volume_counter(Stage::MetadataRead),
            )
            .read_to_end(&mut bytes)?;
            Ok(Some(bytes))
        })
    }

    fn create_descriptor_direct(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        let destination = self.root.join(STORE_DESCRIPTOR_NAME);
        if destination.exists() {
            return Ok(PutResult::AlreadyPresent);
        }
        let temporary = self
            .root
            .join(TEMPORARY_DIRECTORY)
            .join(uuid::Uuid::new_v4().to_string());
        let result = (|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            CountedIo(&mut file, self.volume_counter(Stage::MetadataWrite)).write_all(bytes)?;
            metrics::observe(&self.volume_metrics, Stage::Fsync, || file.sync_all())?;
            drop(file);
            self.publish(&temporary, &destination)
        })();
        let _ = std::fs::remove_file(&temporary);
        let result = result?;
        let _ = metrics::observe(&self.volume_metrics, Stage::Fsync, || {
            cipherfs::core::storage::sync_directory(&self.root)
        });
        Ok(result)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn directory_open_requires_exclusive_index_tail_rename() {
        let root = tempfile::tempdir().unwrap();
        let result =
            DirectoryObjectStore::open_with_tail_rename(root.path(), Default::default(), |_, _| {
                Err(io::ErrorKind::Unsupported.into())
            });
        assert!(matches!(
            result,
            Err(ObjectStoreError::Unsupported(
                EXCLUSIVE_TAIL_RENAME_REQUIRED
            ))
        ));
        assert_eq!(
            std::fs::read_dir(root.path().join("tmp")).unwrap().count(),
            0
        );
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    #[test]
    fn directory_open_rejects_rename_that_can_replace_a_tail() {
        let root = tempfile::tempdir().unwrap();
        let result = DirectoryObjectStore::open_with_tail_rename(
            root.path(),
            Default::default(),
            |source, destination| std::fs::rename(source, destination),
        );
        assert!(matches!(
            result,
            Err(ObjectStoreError::Unsupported(
                EXCLUSIVE_TAIL_RENAME_REQUIRED
            ))
        ));
        assert!(DirectoryObjectStore::open(root.path(), Default::default()).is_ok());
        assert_eq!(
            std::fs::read_dir(root.path().join("tmp")).unwrap().count(),
            0
        );
    }

    use super::*;
    use cipherfs::core::index::{DeviceId, VaultId};

    /// The probe attempts its first rename against an occupied name exactly once.
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    fn open_counting_probes(root: &Path, probes: &AtomicU64) -> ObjectStoreResult<()> {
        DirectoryObjectStore::open_with_tail_rename(root, Default::default(), |source, target| {
            if target.ends_with("occupied") {
                probes.fetch_add(1, Ordering::Relaxed);
            }
            super::super::index_tail::rename_index_tail(source, target)
        })
        .map(|_| ())
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    #[test]
    fn repeated_opens_probe_tail_rename_once_per_directory() {
        let parent = tempfile::tempdir().unwrap();
        for name in ["first", "second"] {
            let root = parent.path().join(name);
            let alias = parent.path().join(format!("{name}-alias"));
            std::fs::create_dir(&root).unwrap();
            std::os::unix::fs::symlink(&root, &alias).unwrap();
            let probes = AtomicU64::new(0);
            for path in [&root, &root, &alias, &root] {
                open_counting_probes(path, &probes).unwrap();
            }
            assert_eq!(probes.load(Ordering::Relaxed), 1, "{name}");
        }
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    #[test]
    fn failed_tail_rename_probe_is_retried_by_the_next_open() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("store");
        let probes = AtomicU64::new(0);
        assert!(open_counting_probes(&root, &probes).is_err());
        assert_eq!(probes.load(Ordering::Relaxed), 0);
        std::fs::create_dir(&root).unwrap();
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::Unsupported] {
            let failed =
                DirectoryObjectStore::open_with_tail_rename(&root, Default::default(), |_, _| {
                    Err(kind.into())
                });
            assert!(failed.is_err());
        }
        open_counting_probes(&root, &probes).unwrap();
        assert_eq!(probes.load(Ordering::Relaxed), 1);
        open_counting_probes(&root, &probes).unwrap();
        assert_eq!(probes.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn tail_rename_is_probed_again_when_another_device_is_mounted() {
        let root = tempfile::tempdir().unwrap();
        let probes = AtomicU64::new(0);
        for device in [Some(1), Some(1), Some(2), Some(2), Some(1)] {
            probe_tail_rename_once(root.path(), device, || {
                probes.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(probes.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn directory_store_translates_declared_paths_and_lists_names() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), Default::default()).unwrap();
        let layout = StoreLayout::new(14, 2).unwrap();
        let descriptor = cipherfs::core::format::StoreDescriptor::new(VaultId([4; 16]), layout);
        assert!(matches!(
            store.create_descriptor(&descriptor.to_bytes()),
            Ok(PutResult::Created)
        ));
        let segment = segment(0x12345, b"segment");
        let checkpoint_bytes = [0x42u8; 116];
        let checkpoint = ObjectName::checkpoint_data(&checkpoint_bytes).unwrap();
        for (name, bytes) in [
            (&segment, b"segment".as_slice()),
            (&checkpoint, checkpoint_bytes.as_slice()),
        ] {
            let mut reader = bytes;
            assert!(matches!(
                store.put(name, &mut reader),
                Ok(PutResult::Created)
            ));
            assert_eq!(store.get(name).unwrap(), Fetch::Found(bytes.to_vec()));
            assert_eq!(
                store.get_range(name, 1, 3).unwrap(),
                Fetch::Found(bytes[1..4].to_vec())
            );
            let physical = layout.path_of(&name.to_string()).unwrap();
            assert!(root.path().join(physical).exists());
        }
        for (prefix, name) in [("i/", &segment), ("k/", &checkpoint)] {
            let page = store.list(prefix, None, 1).unwrap();
            assert_eq!(page.entries.len(), 1);
            assert_eq!(page.entries[0].name, name.to_string());
        }
        store.delete(&segment).unwrap();
        store.delete(&checkpoint).unwrap();
        assert!(store.list("i/", None, 1).unwrap().entries.is_empty());
        assert!(store.list("k/", None, 1).unwrap().entries.is_empty());
    }

    #[test]
    fn directory_store_round_trips_every_object_kind_at_declared_widths() {
        use cipherfs::core::index::StoreId;
        for (digits, chars) in [(12, 0), (14, 2), (15, 1)] {
            let root = tempfile::tempdir().unwrap();
            let store = DirectoryObjectStore::open(root.path(), Default::default()).unwrap();
            let layout = StoreLayout::new(digits, chars).unwrap();
            let descriptor = cipherfs::core::format::StoreDescriptor::new(VaultId([4; 16]), layout);
            store.create_descriptor(&descriptor.to_bytes()).unwrap();
            let device = DeviceId([7; 32]);
            let mut cases = vec![(ObjectName::Store(StoreId([5; 16])), Vec::new())];
            for (kind, payload) in [
                ("i", b"segment".as_slice()),
                ("a", b"audit".as_slice()),
                ("p", b"pack".as_slice()),
                ("c", b"checkpoint".as_slice()),
                ("k", [0x6bu8; 116].as_slice()),
                ("r", b"recovery".as_slice()),
            ] {
                let hash = *blake3::hash(payload).as_bytes();
                let len = payload.len() as u64;
                let name = match kind {
                    "i" => ObjectName::Segment {
                        device,
                        seq: 0x12345,
                        hash,
                        len,
                    },
                    "a" => ObjectName::AuditSegment {
                        device,
                        seq: 0x12345,
                        hash,
                        len,
                    },
                    "p" => ObjectName::Pack {
                        owner: device,
                        slot: 0x12345,
                        hash,
                        len,
                    },
                    "c" => ObjectName::Checkpoint {
                        publisher: device,
                        publication_seq: 0x12345,
                        hash,
                        len,
                    },
                    "k" => ObjectName::CheckpointData { hash, len },
                    "r" => ObjectName::Recovery { hash, len },
                    _ => unreachable!(),
                };
                cases.push((name, payload.to_vec()));
            }
            for (name, bytes) in &cases {
                assert_eq!(
                    store.put(name, &mut bytes.as_slice()).unwrap(),
                    PutResult::Created
                );
                assert_eq!(store.get(name).unwrap(), Fetch::Found(bytes.clone()));
                if bytes.len() > 2 {
                    assert_eq!(
                        store.get_range(name, 1, 2).unwrap(),
                        Fetch::Found(bytes[1..3].to_vec())
                    );
                }
                let text = name.to_string();
                assert!(root.path().join(layout.path_of(&text).unwrap()).exists());
                assert_eq!(
                    store.list(&text[..2], None, 100).unwrap().entries[0].name,
                    text
                );
            }
            for (name, _) in &cases {
                store.delete(name).unwrap();
                assert_eq!(store.get(name).unwrap(), Fetch::NotArrived);
            }
        }
    }

    #[test]
    fn directory_store_pages_index_names_once_at_declared_widths() {
        for (digits, chars) in [(12, 0), (14, 2), (15, 1)] {
            let root = tempfile::tempdir().unwrap();
            let store = DirectoryObjectStore::open(root.path(), Default::default()).unwrap();
            let layout = StoreLayout::new(digits, chars).unwrap();
            store
                .create_descriptor(
                    &cipherfs::core::format::StoreDescriptor::new(VaultId([4; 16]), layout)
                        .to_bytes(),
                )
                .unwrap();
            let mut expected = Vec::new();
            for sequence in [1_u64, 2, 0x1000, 0x10000, 0x12345, 0x12346, 0x100000] {
                let payload = sequence.to_be_bytes();
                let name = segment(sequence, &payload);
                store.put(&name, &mut payload.as_slice()).unwrap();
                expected.push(name.to_string());
            }
            expected.sort();
            let mut seen = Vec::new();
            let mut after = None;
            loop {
                let page = store.list("i/", after.as_deref(), 2).unwrap();
                seen.extend(page.entries.into_iter().map(|entry| entry.name));
                match page.next_after {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            assert_eq!(seen, expected);
        }
    }

    #[test]
    fn absent_descriptor_does_not_cache_default_layout() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), Default::default()).unwrap();
        assert_eq!(store.layout().unwrap(), StoreLayout::default());
        let layout = StoreLayout::new(14, 2).unwrap();
        let bytes =
            cipherfs::core::format::StoreDescriptor::new(VaultId([4; 16]), layout).to_bytes();
        std::fs::write(root.path().join(STORE_DESCRIPTOR_NAME), bytes).unwrap();
        assert_eq!(store.layout().unwrap(), layout);
    }

    #[test]
    fn a_put_after_the_root_disappeared_does_not_recreate_it() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("volume");
        std::fs::create_dir(&root).unwrap();
        let store = DirectoryObjectStore::open(&root, ObjectStoreLimits::default()).unwrap();
        // An unmounted disk: the dedicated directory under its mount point is gone.
        std::fs::rename(&root, parent.path().join("parked")).unwrap();
        let payload = b"segment written while the disk is away";
        assert!(
            store
                .put(&segment(1, payload), &mut payload.as_slice())
                .is_err()
        );
        assert!(!root.exists(), "the absent root was re-created");
    }

    fn segment(seq: u64, payload: &[u8]) -> ObjectName {
        ObjectName::Segment {
            device: DeviceId([7; 32]),
            seq,
            hash: *blake3::hash(payload).as_bytes(),
            len: payload.len() as u64,
        }
    }

    #[test]
    fn upload_walk_visits_more_than_one_page_once_and_stops_on_pending() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), Default::default()).unwrap();
        for seq in 1..=1003 {
            let path = store.path(&segment(seq, b"fixture")).unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"fixture").unwrap();
        }
        std::fs::write(root.path().join("ignored-file"), b"not an object").unwrap();
        let mut visited = std::collections::HashSet::new();
        assert!(
            store
                .visit_upload_objects(root.path(), "", &mut |name| {
                    assert!(visited.insert(name));
                    Ok(true)
                })
                .unwrap()
        );
        assert_eq!(visited.len(), 1003);
        let mut count = 0;
        assert!(
            !store
                .visit_upload_objects(root.path(), "", &mut |_| {
                    count += 1;
                    Ok(count < 129)
                })
                .unwrap()
        );
        assert_eq!(count, 129);
        store.cancel_pending();
        assert!(
            store
                .visit_upload_objects(root.path(), "", &mut |_| Ok(true))
                .is_err()
        );
    }

    #[test]
    fn forced_cloud_folder_never_acknowledges_local_descriptor_without_provider_evidence() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), Default::default())
            .unwrap()
            .with_cloud_folder(true);
        std::fs::write(root.path().join(STORE_DESCRIPTOR_NAME), b"fixture").unwrap();
        assert!(!store.uploads_confirmed().unwrap());
    }

    struct CollectingOnly(std::sync::atomic::AtomicUsize);

    impl ObjectStore for CollectingOnly {
        fn limits(&self) -> ObjectStoreLimits {
            ObjectStoreLimits::default()
        }
        fn put(&self, _: &ObjectName, _: &mut dyn Read) -> ObjectStoreResult<PutResult> {
            Err(ObjectStoreError::Unsupported("fixture write"))
        }
        fn get(&self, _: &ObjectName) -> ObjectStoreResult<Fetch> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Fetch::Found(vec![1; 1024]))
        }
        fn list(&self, _: &str, _: Option<&str>, _: usize) -> ObjectStoreResult<ObjectPage> {
            Err(ObjectStoreError::Unsupported("fixture list"))
        }
        fn delete(&self, _: &ObjectName) -> ObjectStoreResult<()> {
            Err(ObjectStoreError::Unsupported("fixture delete"))
        }
    }

    #[test]
    fn default_streaming_read_does_not_fall_back_to_a_collecting_read() {
        let store = CollectingOnly(std::sync::atomic::AtomicUsize::new(0));
        let mut output = tempfile::tempfile().unwrap();
        assert!(matches!(
            store.get_to_writer(
                &ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &[1; 1024]).unwrap(),
                &mut output
            ),
            Err(ObjectStoreError::Unsupported("streaming object reads"))
        ));
        assert_eq!(store.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(output.metadata().unwrap().len(), 0);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn cloud_publication_race_moves_one_source_without_replacing_the_winner() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())
            .unwrap()
            .with_cloud_folder(true);
        let sources = [
            root.path().join("tmp/first"),
            root.path().join("tmp/second"),
        ];
        let payloads = [b"first".as_slice(), b"second".as_slice()];
        for (source, payload) in sources.iter().zip(payloads) {
            std::fs::write(source, payload).unwrap();
        }
        let destination = root.path().join("destination");
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let workers: Vec<_> = sources
                .iter()
                .map(|source| {
                    scope.spawn(|| {
                        barrier.wait();
                        store.publish(source, &destination).unwrap()
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            results.iter().filter(|r| **r == PutResult::Created).count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == PutResult::AlreadyPresent)
                .count(),
            1
        );
        let winner = results
            .iter()
            .position(|r| *r == PutResult::Created)
            .unwrap();
        let loser = 1 - winner;
        assert_eq!(std::fs::read(&destination).unwrap(), payloads[winner]);
        assert!(
            !sources[winner].exists(),
            "exclusive rename must move the source"
        );
        assert_eq!(std::fs::read(&sources[loser]).unwrap(), payloads[loser]);
    }

    #[test]
    fn version_tests_new_store_descriptor_uses_vault_write_format() {
        let root = tempfile::tempdir().unwrap();
        let vault = cipherfs::core::Vault::create(root.path().join("vault"), "pw").unwrap();
        let store_path = root.path().join("store");
        std::fs::create_dir(&store_path).unwrap();
        let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default()).unwrap();
        assert!(store.read_descriptor().unwrap().is_none());
        crate::sync::VaultSyncEngine::new(&vault, &store)
            .store_id()
            .unwrap();
        let bytes = store.read_descriptor().unwrap().unwrap();
        let descriptor = cipherfs::core::format::StoreDescriptor::parse(&bytes).unwrap();
        assert_eq!(descriptor.vault_id, vault.vault_id().unwrap());
    }

    #[test]
    fn cloud_missing_objects_preserve_not_arrived_semantics() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())
            .unwrap()
            .with_cloud_folder(true);
        let name = segment(1, b"missing");
        assert_eq!(store.get(&name).unwrap(), Fetch::NotArrived);
        assert_eq!(store.get_range(&name, 0, 1).unwrap(), Fetch::NotArrived);
        assert!(!store.get_to_writer(&name, &mut std::io::sink()).unwrap());
        assert_eq!(store.read_descriptor().unwrap(), None);
    }

    #[test]
    fn cancelled_directory_scope_stops_io_without_poisoning_a_fresh_owner() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap();
        let name = segment(1, b"retained");
        store.put(&name, &mut &b"retained"[..]).unwrap();
        let old = store
            .scoped_transport()
            .unwrap_or_else(|| Arc::new(store.clone()));
        old.cancel_pending();
        assert!(old.is_closed());
        assert!(!old.content_available());
        for result in [old.get(&name), old.get_range(&name, 0, 1)] {
            assert!(matches!(
                result,
                Err(ObjectStoreError::Credential(
                    crate::sync::credentials::CredentialError::Cancelled
                ))
            ));
        }
        assert!(old.list("", None, 100).is_err());
        assert!(old.get_to_writer(&name, &mut std::io::sink()).is_err());
        assert!(old.put(&segment(2, b"new"), &mut &b"new"[..]).is_err());
        let fresh = store
            .scoped_transport()
            .unwrap_or_else(|| Arc::new(store.clone()));
        assert!(!fresh.is_closed());
        assert_eq!(
            fresh.get(&name).unwrap(),
            Fetch::Found(b"retained".to_vec())
        );
        assert_eq!(
            store.get(&name).unwrap(),
            Fetch::Found(b"retained".to_vec())
        );
    }

    #[test]
    fn cloud_metadata_reads_do_not_starve_content_ranges() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())
            .unwrap()
            .with_cloud_folder(true)
            .with_read_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        store
            .create_descriptor(
                &cipherfs::core::format::StoreDescriptor::new(
                    VaultId([1; 16]),
                    StoreLayout::default(),
                )
                .to_bytes(),
            )
            .unwrap();
        let name =
            ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, b"content").unwrap();
        store.put(&name, &mut &b"content"[..]).unwrap();
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let (entered, entries) = std::sync::mpsc::channel();
        let mut metadata = store.clone();
        metadata.read_hook = Some(Arc::new({
            let gate = gate.clone();
            move || {
                let _ = entered.send(());
                let released = gate.0.lock().unwrap();
                let _released = gate.1.wait_while(released, |done| !*done).unwrap();
            }
        }));
        let result = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| metadata.upload_state(UploadTarget::Descriptor)))
                .collect();
            // The old shared pool admits all eight blocked metadata jobs. A
            // reserved metadata pool admits fewer, so observe only a bounded window.
            let until = std::time::Instant::now() + std::time::Duration::from_millis(250);
            while entries
                .recv_timeout(until.saturating_duration_since(std::time::Instant::now()))
                .is_ok()
            {}
            let result = store.get_range(&name, 0, 7);
            *gate.0.lock().unwrap() = true;
            gate.1.notify_all();
            for worker in workers {
                let _ = worker.join().unwrap();
            }
            result
        });
        assert_eq!(result.unwrap(), Fetch::Found(b"content".to_vec()));
    }

    #[test]
    fn default_cloud_read_returns_unavailable_within_twenty_seconds() {
        let root = tempfile::tempdir().unwrap();
        let mut store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())
            .unwrap()
            .with_cloud_folder(true);
        let (release, wait) = std::sync::mpsc::channel();
        let wait = std::sync::Mutex::new(wait);
        store.read_hook = Some(Arc::new(move || {
            let _ = wait.lock().unwrap().recv();
        }));
        let started = std::time::Instant::now();
        let result = store.get(&segment(1, b"blocked"));
        let elapsed = started.elapsed();
        let _ = release.send(());
        assert!(matches!(result, Err(ObjectStoreError::ContentUnavailable)));
        assert!(elapsed < std::time::Duration::from_secs(20));
    }

    #[test]
    fn timed_out_identical_cloud_ranges_do_not_multiply_native_workers() {
        static POOL: crate::sync::cloud_folder::TestContentReadPool =
            crate::sync::cloud_folder::TestContentReadPool::new();
        POOL.scope(|| {
            let root = tempfile::tempdir().unwrap();
            let mut store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())
                .unwrap()
                .with_cloud_folder(true)
                .with_read_timeout(std::time::Duration::from_millis(250))
                .unwrap();
            store
                .create_descriptor(
                    &cipherfs::core::format::StoreDescriptor::new(
                        VaultId([1; 16]),
                        StoreLayout::default(),
                    )
                    .to_bytes(),
                )
                .unwrap();
            let device = cipherfs::core::index::DeviceId([37; 32]);
            let blocked = ObjectName::pack(device, 1, b"blocked").unwrap();
            let other = ObjectName::pack(device, 2, b"other").unwrap();
            store.put(&blocked, &mut &b"blocked"[..]).unwrap();
            store.put(&other, &mut &b"other"[..]).unwrap();
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
            let (entered, arrivals) = std::sync::mpsc::channel();
            store.read_hook = Some(Arc::new({
                let calls = calls.clone();
                let gate = gate.clone();
                move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let _ = entered.send(());
                    let ready = gate.0.lock().unwrap();
                    drop(gate.1.wait_while(ready, |ready| !*ready).unwrap());
                }
            }));
            let initial = store.get_range(&blocked, 0, 7);
            let arrived = arrivals.recv_timeout(std::time::Duration::from_secs(1));
            store = store
                .with_read_timeout(std::time::Duration::from_millis(20))
                .unwrap();
            let retries: Vec<_> = (0..3).map(|_| store.get_range(&blocked, 0, 7)).collect();
            let mut unblocked = store
                .clone()
                .with_read_timeout(std::time::Duration::from_millis(100))
                .unwrap();
            unblocked.read_hook = None;
            let unrelated = unblocked.get_range(&other, 0, 5);
            let observed_calls = calls.load(Ordering::SeqCst);
            *gate.0.lock().unwrap() = true;
            gate.1.notify_all();
            let recovered = unblocked
                .with_read_timeout(std::time::Duration::from_secs(2))
                .unwrap()
                .get_range(&blocked, 0, 7);
            assert!(arrived.is_ok());
            assert!(matches!(initial, Err(ObjectStoreError::ContentUnavailable)));
            assert!(
                retries
                    .into_iter()
                    .all(|result| matches!(result, Err(ObjectStoreError::ContentUnavailable)))
            );
            assert_eq!(
                observed_calls, 1,
                "retries must join a still-running physical read"
            );
            assert_eq!(unrelated.unwrap(), Fetch::Found(b"other".to_vec()));
            assert_eq!(recovered.unwrap(), Fetch::Found(b"blocked".to_vec()));
        });
    }

    #[test]
    fn different_cloud_ranges_can_enter_native_reads_concurrently() {
        static POOL: crate::sync::cloud_folder::TestContentReadPool =
            crate::sync::cloud_folder::TestContentReadPool::new();
        let root = tempfile::tempdir().unwrap();
        let mut store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())
            .unwrap()
            .with_cloud_folder(true)
            .with_read_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        store
            .create_descriptor(
                &cipherfs::core::format::StoreDescriptor::new(
                    VaultId([1; 16]),
                    StoreLayout::default(),
                )
                .to_bytes(),
            )
            .unwrap();
        let name =
            ObjectName::pack(cipherfs::core::index::DeviceId([39; 32]), 1, b"abcdefgh").unwrap();
        store.put(&name, &mut &b"abcdefgh"[..]).unwrap();
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let (entered, arrivals) = std::sync::mpsc::channel();
        store.read_hook = Some(Arc::new({
            let gate = gate.clone();
            move || {
                let _ = entered.send(());
                let ready = gate.0.lock().unwrap();
                drop(gate.1.wait_while(ready, |ready| !*ready).unwrap());
            }
        }));
        let (both_entered, first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| POOL.scope(|| store.get_range(&name, 0, 4)));
            let second = scope.spawn(|| POOL.scope(|| store.get_range(&name, 4, 4)));
            let both = arrivals
                .recv_timeout(std::time::Duration::from_secs(1))
                .is_ok()
                && arrivals
                    .recv_timeout(std::time::Duration::from_secs(1))
                    .is_ok();
            *gate.0.lock().unwrap() = true;
            gate.1.notify_all();
            (both, first.join().unwrap(), second.join().unwrap())
        });
        assert!(
            both_entered,
            "distinct ranges must not wait behind one another"
        );
        assert_eq!(first.unwrap(), Fetch::Found(b"abcd".to_vec()));
        assert_eq!(second.unwrap(), Fetch::Found(b"efgh".to_vec()));
    }

    #[test]
    fn cloud_read_deadlines_cover_collecting_streaming_and_range_reads() {
        let root = tempfile::tempdir().unwrap();
        let mut store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())
            .unwrap()
            .with_cloud_folder(true)
            .with_read_timeout(std::time::Duration::from_secs(20))
            .unwrap();
        let name = segment(1, b"body");
        store.put(&name, &mut &b"body"[..]).unwrap();
        // Setup is not the deadline under test. Apply the short deadline only
        // after the fixture has been published.
        store = store
            .with_read_timeout(std::time::Duration::from_millis(5))
            .unwrap();
        store.read_hook = Some(Arc::new(|| {
            std::thread::sleep(std::time::Duration::from_millis(40))
        }));
        let started = std::time::Instant::now();
        assert!(matches!(
            store.get(&name),
            Err(ObjectStoreError::ContentUnavailable)
        ));
        assert!(matches!(
            store.get_to_writer(&name, &mut std::io::sink()),
            Err(ObjectStoreError::ContentUnavailable)
        ));
        assert!(matches!(
            store.get_range(&name, 0, 1),
            Err(ObjectStoreError::ContentUnavailable)
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        store.read_hook = None;
        // Native coordination has a scheduling cost. Recovery uses the
        // generous recovery deadline; all three injected stalls above still fail at
        // the tiny deadline, with the original timing assertion unchanged.
        store = store
            .with_read_timeout(std::time::Duration::from_secs(20))
            .unwrap();
        assert_eq!(store.get(&name).unwrap(), Fetch::Found(b"body".to_vec()));
        store
            .authorization_denied
            .store(true, std::sync::atomic::Ordering::Release);
        store.read_hook = Some(Arc::new(|| {
            panic!("authorization denial must not retry filesystem I/O")
        }));
        assert!(matches!(
            store.get(&name),
            Err(ObjectStoreError::AuthorizationRequired { .. })
        ));
        assert!(matches!(
            store.list("", None, 10),
            Err(ObjectStoreError::AuthorizationRequired { .. })
        ));
    }

    #[test]
    fn paths_are_lower_case_and_survive_a_case_insensitive_filesystem() {
        // Enough packs that a case-sensitive encoding would have produced
        // shard directories differing only in case.
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap();
        let payloads: Vec<Vec<u8>> = (0u32..300).map(|i| i.to_le_bytes().to_vec()).collect();
        let names: Vec<ObjectName> = payloads
            .iter()
            .map(|p| ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, p).unwrap())
            .collect();
        for (name, payload) in names.iter().zip(&payloads) {
            assert_eq!(
                store.put(name, &mut payload.as_slice()).unwrap(),
                PutResult::Created
            );
        }
        let mut listed = Vec::new();
        let mut after = None;
        loop {
            let page = store.list("p/", after.as_deref(), 97).unwrap();
            listed.extend(page.entries.into_iter().map(|entry| entry.name));
            after = page.next_after;
            if after.is_none() {
                break;
            }
        }
        let mut expected: Vec<String> = names.iter().map(ToString::to_string).collect();
        expected.sort();
        assert_eq!(listed, expected);
        store.delete(&names[0]).unwrap();
        assert_eq!(store.get(&names[0]).unwrap(), Fetch::NotArrived);
        assert_eq!(
            store.get(&names[1]).unwrap(),
            Fetch::Found(payloads[1].clone())
        );
        let mut pending = vec![root.path().to_path_buf()];
        while let Some(directory) = pending.pop() {
            for entry in std::fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let file_name = entry.file_name().into_string().unwrap();
                assert_eq!(file_name, file_name.to_ascii_lowercase());
                if entry.file_type().unwrap().is_dir() {
                    pending.push(entry.path());
                }
            }
        }
        // Files that are not object paths are ignored, not listed.
        std::fs::create_dir_all(root.path().join("p/zz")).unwrap();
        std::fs::write(root.path().join("p/zz/Upper-Case"), b"x").unwrap();
        std::fs::write(root.path().join("p/zz/.hidden"), b"x").unwrap();
        assert_eq!(
            store.list("p/zz/", None, 10).unwrap().entries,
            Vec::<ObjectEntry>::new()
        );
    }

    #[test]
    fn descriptor_is_create_once_and_not_listed() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap();
        let first =
            cipherfs::core::format::StoreDescriptor::new(VaultId([1; 16]), Default::default())
                .to_bytes();
        let second =
            cipherfs::core::format::StoreDescriptor::new(VaultId([2; 16]), Default::default())
                .to_bytes();
        assert_eq!(store.read_descriptor().unwrap(), None);
        assert_eq!(store.create_descriptor(&first).unwrap(), PutResult::Created);
        assert_eq!(
            store.create_descriptor(&second).unwrap(),
            PutResult::AlreadyPresent
        );
        assert_eq!(store.read_descriptor().unwrap(), Some(first));
        assert!(store.list("", None, 10).unwrap().entries.is_empty());
        assert!(
            std::fs::read_dir(root.path().join(TEMPORARY_DIRECTORY))
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn put_is_create_once_and_get_verifies_names() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap();
        let name = segment(1, b"payload");
        assert_eq!(store.get(&name).unwrap(), Fetch::NotArrived);
        assert_eq!(
            store.put(&name, &mut &b"payload"[..]).unwrap(),
            PutResult::Created
        );
        assert_eq!(
            store.put(&name, &mut &b"payload"[..]).unwrap(),
            PutResult::AlreadyPresent
        );
        assert!(matches!(
            store.put(&segment(2, b"other"), &mut &b"payload"[..]),
            Err(ObjectStoreError::Integrity)
        ));
        assert_eq!(store.get(&name).unwrap(), Fetch::Found(b"payload".to_vec()));
        assert_eq!(
            store.get_range(&name, 1, 3).unwrap(),
            Fetch::Found(b"ayl".to_vec())
        );
        assert_eq!(store.get_range(&name, 5, 3).unwrap(), Fetch::NotArrived);
        // A truncated or replaced file is not-arrived, never an error.
        std::fs::write(store.path(&name).unwrap(), b"pay").unwrap();
        assert_eq!(store.get(&name).unwrap(), Fetch::NotArrived);
        assert_eq!(store.get_range(&name, 0, 1).unwrap(), Fetch::NotArrived);
        store.delete(&name).unwrap();
        store.delete(&name).unwrap();
        assert_eq!(store.get(&name).unwrap(), Fetch::NotArrived);
    }

    #[test]
    fn listing_is_ordered_paged_and_ignores_temporaries() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap();
        let mut names = Vec::new();
        for seq in 1..=5u64 {
            let payload = seq.to_be_bytes();
            let name = segment(seq, &payload);
            store.put(&name, &mut &payload[..]).unwrap();
            names.push(name.to_string());
        }
        let marker = ObjectName::Store(cipherfs::core::index::StoreId([1; 16]));
        store.put(&marker, &mut &b""[..]).unwrap();
        std::fs::write(root.path().join("tmp").join("partial"), b"x").unwrap();
        let first = store.list("i/", None, 2).unwrap();
        assert_eq!(first.entries.len(), 2);
        let second = store.list("i/", first.next_after.as_deref(), 10).unwrap();
        assert_eq!(second.entries.len(), 3);
        assert!(second.next_after.is_none());
        let all: Vec<_> = first
            .entries
            .into_iter()
            .chain(second.entries)
            .map(|entry| entry.name)
            .collect();
        assert_eq!(all, names);
        assert_eq!(store.list("s/", None, 10).unwrap().entries.len(), 1);
        assert!(store.list("p/", None, 10).unwrap().entries.is_empty());
    }

    #[test]
    fn canonical_names_reach_all_directories_and_partial_prefix_pages()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())?;
        let payload = [0x42u8; 116];
        let hash = *blake3::hash(&payload).as_bytes();
        let len = payload.len() as u64;
        let names = [
            ObjectName::Store(cipherfs::core::index::StoreId([2; 16])),
            ObjectName::Segment {
                device: DeviceId([1; 32]),
                seq: 1,
                hash,
                len,
            },
            ObjectName::Segment {
                device: DeviceId([16; 32]),
                seq: 1,
                hash,
                len,
            },
            ObjectName::Segment {
                device: DeviceId([16; 32]),
                seq: 2,
                hash,
                len,
            },
            ObjectName::Pack {
                owner: cipherfs::core::index::DeviceId([7; 32]),
                slot: 1,
                hash,
                len,
            },
            ObjectName::Checkpoint {
                publisher: DeviceId([1; 32]),
                publication_seq: 1,
                hash,
                len,
            },
            ObjectName::CheckpointData { hash, len },
            ObjectName::Recovery { hash, len },
        ];
        for name in names {
            assert_eq!(ObjectName::parse_checked(&name.to_string())?, name);
            assert_eq!(store.put(&name, &mut &payload[..])?, PutResult::Created);
            assert_eq!(store.get(&name)?, Fetch::Found(payload.to_vec()));
        }
        let mut expected: Vec<_> = names.iter().map(ToString::to_string).collect();
        expected.sort();
        let mut actual = Vec::new();
        let mut after = None;
        loop {
            let page = store.list("", after.as_deref(), 2)?;
            actual.extend(page.entries.into_iter().map(|entry| entry.name));
            after = page.next_after;
            if after.is_none() {
                break;
            }
        }
        assert_eq!(actual, expected);
        // Fixed-width base32 text keeps the raw device order.
        assert!(names[1].to_string() < names[2].to_string());
        let prefix = ObjectName::device_segment_prefix(&DeviceId([16; 32]));
        let partial_prefix = prefix
            .strip_suffix('/')
            .ok_or("Missing fixture prefix suffix")?;
        let first = store.list(partial_prefix, None, 1)?;
        assert_eq!(first.entries[0].name, names[2].to_string());
        let last = store.list(partial_prefix, first.next_after.as_deref(), 1)?;
        assert_eq!(last.entries[0].name, names[3].to_string());
        assert_eq!(last.next_after, None);
        let cursor = ObjectName::segment_cursor_after(&DeviceId([16; 32]), 1);
        assert_eq!(
            store.list(&prefix, Some(&cursor), 2)?.entries[0].name,
            names[3].to_string()
        );
        let pack = names[4].to_string();
        let (pack_prefix, _) = pack
            .rsplit_once('/')
            .ok_or("Missing fixture pack directory")?;
        assert_eq!(
            store.list(&format!("{pack_prefix}/"), None, 2)?.entries[0].name,
            pack
        );
        Ok(())
    }

    /// Writes `name` straight into the tree (faster than `put` for thousands).
    fn plant(root: &Path, name: &str, bytes: &[u8]) {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn all_pages(page: impl Fn(Option<&str>) -> ObjectStoreResult<ObjectPage>) -> Vec<ObjectEntry> {
        let mut entries = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let next = page(after.as_deref()).unwrap();
            entries.extend(next.entries);
            match next.next_after {
                Some(cursor) => after = Some(cursor),
                None => return entries,
            }
        }
    }

    #[test]
    fn paged_directory_walk_matches_the_exhaustive_listing() {
        let root = tempfile::tempdir().unwrap();
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap();
        let devices = [DeviceId([3; 32]), DeviceId([16; 32])];
        let mut names = Vec::new();
        // Several shards per device, with sequences on both sides of each
        // shard boundary and a sparse far shard.
        let mut seqs: Vec<u64> = (1..=40).collect();
        seqs.extend([0xffe, 0xfff, 0x1000, 0x1001, 0x1ffe, 0x1fff, 0x2000, 0x2001]);
        seqs.extend([0x5000, 0x5abc, 0x1_0000, u64::MAX]);
        for device in devices {
            for seq in &seqs {
                let payload = seq.to_le_bytes();
                let len = 1 + (*seq % 7);
                for name in [
                    ObjectName::Segment {
                        device,
                        seq: *seq,
                        hash: *blake3::hash(&payload).as_bytes(),
                        len,
                    },
                    ObjectName::AuditSegment {
                        device,
                        seq: *seq,
                        hash: [*seq as u8; 32],
                        len,
                    },
                    ObjectName::Pack {
                        owner: device,
                        slot: *seq,
                        hash: [(*seq >> 8) as u8; 32],
                        len,
                    },
                ] {
                    names.push(name.to_string());
                }
            }
        }
        names.push(ObjectName::Store(cipherfs::core::index::StoreId([1; 16])).to_string());
        names.push(
            ObjectName::CheckpointData {
                hash: [5; 32],
                len: 3,
            }
            .to_string(),
        );
        for name in &names {
            plant(root.path(), name, b"x");
        }
        // Entries that are never objects, at the root and inside shards.
        let shard = names[0].rsplit_once('/').unwrap().0.to_owned();
        plant(root.path(), &format!("{shard}/.hidden"), b"x");
        plant(root.path(), &format!("{shard}/Upper-Case"), b"x");
        plant(root.path(), &format!("{shard}/Nested/{}", "a"), b"x");
        plant(root.path(), "i/Other/0000000000000/x", b"x");
        plant(root.path(), "tmp/i/x", b"x");
        plant(
            root.path(),
            STORE_DESCRIPTOR_NAME,
            &cipherfs::core::format::StoreDescriptor::new(VaultId([1; 16]), Default::default())
                .to_bytes(),
        );
        std::fs::create_dir_all(root.path().join("p/empty/0000000000000")).unwrap();
        names.sort();

        let mut prefixes = vec![
            String::new(),
            "i/".to_owned(),
            "a/".to_owned(),
            "p/".to_owned(),
            "i".to_owned(),
            "q/".to_owned(),
            "i/ed25519-".to_owned(),
        ];
        let mut cursors: Vec<Option<String>> = vec![None, Some(String::new()), Some("~".into())];
        for device in devices {
            let segments = ObjectName::device_segment_prefix(&device);
            prefixes.push(segments.clone());
            prefixes.push(segments.trim_end_matches('/').to_owned());
            prefixes.push(ObjectName::owner_pack_prefix(&device));
            prefixes.push(ObjectName::device_audit_prefix(&device));
            for seq in [0xfff, 0x1000, 0x2000, 0x5abc] {
                let shard = ObjectName::sequence_shard(seq);
                // Prefixes ending on and inside a shard directory.
                prefixes.push(format!("{segments}{shard}/"));
                prefixes.push(format!("{segments}{shard}"));
                prefixes.push(format!("{segments}{}", &shard[..7]));
                prefixes.push(ObjectName::segment_position_prefix(&device, seq));
                let position = format!("{segments}{shard}/{seq:016x}");
                prefixes.push(position[..segments.len() + 18].to_owned());
                // Cursors exactly on shard boundaries and on cursor jumps.
                cursors.push(Some(format!("{segments}{shard}")));
                cursors.push(Some(format!("{segments}{shard}/")));
                cursors.push(Some(format!("{segments}{shard}0")));
                cursors.push(Some(format!("{segments}{shard}~")));
                cursors.push(Some(ObjectName::segment_cursor_after(&device, seq)));
                cursors.push(Some(ObjectName::segment_cursor_after(&device, seq - 1)));
            }
        }
        for name in names.iter().step_by(17) {
            cursors.push(Some(name.clone()));
            cursors.push(Some(name[..name.len() - 1].to_owned()));
        }
        for prefix in &prefixes {
            for page_size in [1, 2, 7, 1000] {
                for after in &cursors {
                    assert_eq!(
                        store
                            .list_direct(prefix, after.as_deref(), page_size)
                            .unwrap(),
                        store
                            .list_exhaustive(prefix, after.as_deref(), page_size)
                            .unwrap(),
                        "prefix {prefix:?} after {after:?} page {page_size}"
                    );
                }
            }
            let paged = all_pages(|after| store.list_direct(prefix, after, 5));
            assert_eq!(
                paged,
                all_pages(|after| store.list_exhaustive(prefix, after, 5))
            );
            let expected: Vec<&String> = names
                .iter()
                .filter(|n| n.starts_with(prefix.as_str()))
                .collect();
            assert_eq!(paged.iter().map(|e| &e.name).collect::<Vec<_>>(), expected);
        }
    }
}

impl DirectoryObjectStore {
    /// The directory this store keeps its objects in.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Explicit confirmation for cloud folders outside the detected roots.
    pub fn with_cloud_folder(mut self, enabled: bool) -> Self {
        if enabled && !self.cloud_folder {
            super::cloud_folder::release_register_root(&self.root);
        }
        self.cloud_folder |= enabled;
        self
    }
    /// Container target for tests; production uses the default of the store kind.
    pub fn with_index_container_target_bytes(mut self, bytes: u64) -> ObjectStoreResult<Self> {
        if !(65_536..=33_554_432).contains(&bytes) {
            return Err(ObjectStoreError::InvalidConfiguration(
                "index container target must be between 65536 and 33554432",
            ));
        }
        self.index_target_bytes = Some(bytes);
        Ok(self)
    }
    /// Filesystem type of the root for diagnostics; empty when unknown.
    pub fn index_filesystem_description(&self) -> String {
        #[cfg(any(unix, windows))]
        {
            crate::sync::index_tail::filesystem_description(&self.root)
        }
        #[cfg(not(any(unix, windows)))]
        {
            String::new()
        }
    }
    fn tail_directory(&self) -> crate::sync::index_tail::TailDirectory<'_> {
        crate::sync::index_tail::TailDirectory {
            store: self,
            root: &self.root,
            metrics: &self.volume_metrics,
        }
    }
    /// Upper bound for a cloud hydration read (15 seconds by default).
    pub fn with_read_timeout(mut self, timeout: std::time::Duration) -> ObjectStoreResult<Self> {
        if timeout.is_zero() {
            return Err(ObjectStoreError::InvalidConfiguration(
                "read timeout must be positive",
            ));
        }
        self.read_timeout = timeout;
        Ok(self)
    }
    fn before_read(&self) {
        #[cfg(test)]
        if let Some(hook) = &self.read_hook {
            hook();
        }
    }
    fn check_authorization(&self) -> ObjectStoreResult<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(crate::sync::credentials::CredentialError::Cancelled.into());
        }
        if self
            .authorization_denied
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(super::cloud_folder::authorization_error());
        }
        Ok(())
    }
    fn map_result<T>(&self, result: ObjectStoreResult<T>) -> ObjectStoreResult<T> {
        let result = result.map_err(|error| match error {
            ObjectStoreError::Io(error) => super::cloud_folder::directory_io_error(error),
            other => other,
        });
        if matches!(result, Err(ObjectStoreError::AuthorizationRequired { .. })) {
            self.authorization_denied
                .store(true, std::sync::atomic::Ordering::Release);
        }
        result
    }
    fn io<T>(&self, job: impl FnOnce() -> ObjectStoreResult<T>) -> ObjectStoreResult<T> {
        self.check_authorization()?;
        self.map_result(job())
    }
    fn read_io<T: Send + 'static>(
        &self,
        class: ReadClass,
        job: impl FnOnce(Self) -> ObjectStoreResult<T> + Send + 'static,
    ) -> ObjectStoreResult<T> {
        self.read_io_until(
            class,
            std::time::Instant::now() + self.read_timeout,
            job,
            None,
        )
    }

    fn read_request_io<T: Send + 'static>(
        &self,
        request: ReadRequest,
        class: ReadClass,
        job: impl FnOnce(Self) -> ObjectStoreResult<T> + Send + 'static,
    ) -> ObjectStoreResult<T> {
        self.check_authorization()?;
        if !self.cloud_folder {
            return self.read_io(class, job);
        }
        let deadline = std::time::Instant::now() + self.read_timeout;
        let pending = self.read_gate.acquire(request, deadline)?;
        self.read_io_until(class, deadline, job, Some(pending))
    }

    fn read_io_until<T: Send + 'static>(
        &self,
        class: ReadClass,
        deadline: std::time::Instant,
        job: impl FnOnce(Self) -> ObjectStoreResult<T> + Send + 'static,
        pending: Option<PendingRead>,
    ) -> ObjectStoreResult<T> {
        self.check_authorization()?;
        let store = self.clone();
        if self.cloud_folder {
            super::cloud_folder::bounded_read(class, deadline, move || {
                let _pending = pending;
                store.check_authorization()?;
                store.before_read();
                let result = job(store.clone());
                store.map_result(result)
            })
        } else {
            self.map_result(job(store))
        }
    }
}

impl ObjectStore for DirectoryObjectStore {
    fn layout(&self) -> ObjectStoreResult<StoreLayout> {
        if let Some(layout) = *self
            .layout_cache
            .lock()
            .map_err(|_| ObjectStoreError::Transport("store layout cache poisoned"))?
        {
            return Ok(layout);
        }
        let Some(bytes) = self.read_descriptor()? else {
            return Ok(StoreLayout::default());
        };
        let descriptor = cipherfs::core::format::StoreDescriptor::parse(&bytes)
            .map_err(|_| ObjectStoreError::InvalidConfiguration("invalid store descriptor"))?;
        let layout = descriptor.layout();
        *self
            .layout_cache
            .lock()
            .map_err(|_| ObjectStoreError::Transport("store layout cache poisoned"))? =
            Some(layout);
        Ok(layout)
    }
    fn index_appendable(&self) -> bool {
        !self.cloud_folder
            && *self
                .index_appendable
                .get_or_init(|| crate::sync::index_tail::probe_appendable(&self.root))
    }
    fn index_container_target_bytes(&self) -> u64 {
        self.index_target_bytes
            .unwrap_or(if self.index_appendable() {
                8 * 1024 * 1024
            } else {
                DEFAULT_INDEX_CONTAINER_TARGET_BYTES
            })
    }
    fn append_index(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        self.append_index_after_checkpoint(device, through_seq, return_start, 0, segment)
    }
    fn append_index_after_checkpoint(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        compacted_through: u64,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        if !self.index_appendable() {
            return Err(ObjectStoreError::Unsupported("index tail append"));
        }
        let target = self.index_container_target_bytes();
        self.io(|| {
            self.tail_directory().append(
                device,
                through_seq,
                target,
                return_start,
                compacted_through,
                segment,
            )
        })
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<IndexTail>> {
        if !self.index_appendable() {
            return Ok(Vec::new());
        }
        self.io(|| self.tail_directory().list_tails())
    }
    fn read_index_tail(&self, tail: &IndexTail) -> ObjectStoreResult<Fetch> {
        self.io(|| self.tail_directory().read_tail(tail))
    }
    fn object_created_at(
        &self,
        name: &ObjectName,
    ) -> ObjectStoreResult<Option<std::time::SystemTime>> {
        match std::fs::metadata(self.path(name)?) {
            Ok(metadata) => Ok(metadata.created().ok()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    fn confirms_absent(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        let path = self.path(name)?;
        self.read_io(
            ReadClass::Metadata,
            move |_| match std::fs::symlink_metadata(&path) {
                Ok(_) => Ok(false),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
                Err(error) => Err(error.into()),
            },
        )
    }
    fn uploads_confirmed(&self) -> ObjectStoreResult<bool> {
        self.check_authorization()?;
        if !self.cloud_folder {
            return Ok(true);
        }
        if self.upload_state(UploadTarget::Descriptor)? != UploadState::Uploaded {
            return Ok(false);
        }
        const BATCH_COUNT: usize = 128;
        let mut batch = Vec::with_capacity(BATCH_COUNT);
        let complete = self.visit_upload_objects(&self.root, "", &mut |name| {
            batch.push(name);
            if batch.len() < BATCH_COUNT {
                return Ok(true);
            }
            self.confirm_upload_batch(std::mem::replace(
                &mut batch,
                Vec::with_capacity(BATCH_COUNT),
            ))
        })?;
        if !complete {
            return Ok(false);
        }
        if batch.is_empty() {
            Ok(true)
        } else {
            self.confirm_upload_batch(batch)
        }
    }

    fn prefetch_content(&self, _name: &ObjectName) {
        #[cfg(target_os = "macos")]
        {
            if !self.cloud_folder
                || !matches!(Self::read_class(_name), ReadClass::Content)
                || self.check_authorization().is_err()
            {
                return;
            }
            let store = self.clone();
            let name = *_name;
            let Some(pending) = self.read_gate.try_acquire(ReadRequest::Prefetch(name)) else {
                return;
            };
            super::cloud_folder::prefetch_read(move || {
                let _pending = pending;
                if store.check_authorization().is_err() {
                    return;
                }
                let started = std::time::Instant::now();
                // The accessor intentionally reads no bytes. File Provider
                // materializes the named file before invoking it; the later
                // range read still verifies and publishes one body at a time.
                let Ok(path) = store.path(&name) else {
                    return;
                };
                let result = super::cloud_folder::coordinated_read(&path, true, |_| Ok(()));
                if result.is_err() || started.elapsed() >= std::time::Duration::from_secs(10) {
                    tracing::debug!(
                        error_code = "cloud_content_prefetch_completed",
                        access_completed = result.is_ok(),
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "Optional cloud materialization finished"
                    );
                }
            });
        }
    }

    fn limits(&self) -> ObjectStoreLimits {
        self.limits
    }
    fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
        let mut scoped = self.clone();
        scoped.cancelled = Arc::default();
        Some(Arc::new(scoped))
    }
    fn cancel_pending(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
    fn content_available(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire)
    }
    fn is_closed(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
    fn requires_upload_confirmation(&self) -> bool {
        self.cloud_folder
    }
    fn upload_state(&self, target: UploadTarget<'_>) -> ObjectStoreResult<UploadState> {
        // A confirmed object marks the root for the release reconciler.
        let (path, object) = match target {
            UploadTarget::Object(name) => (self.path(name)?, true),
            UploadTarget::Descriptor => (self.root.join(STORE_DESCRIPTOR_NAME), false),
        };
        self.read_io(ReadClass::Metadata, move |store| {
            let state = super::cloud_folder::native_upload_state(&path)?;
            if object && store.cloud_folder && state == UploadState::Uploaded {
                super::cloud_folder::release_upload_confirmed(&store.root);
            }
            Ok(state)
        })
    }
    fn recreate_object(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        // A bounded, verified read: the bytes written back are exactly the
        // bytes the name commits to.
        let Fetch::Found(bytes) = self.get(name)? else {
            return Ok(false);
        };
        if !name.matches_payload(&bytes) {
            return Ok(false);
        }
        metrics::observe(&self.volume_metrics, Self::volume_stage(name, true), || {
            self.io(|| self.recreate_direct(name, &bytes))
        })
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        metrics::observe(&self.volume_metrics, Self::volume_stage(name, true), || {
            self.io(|| self.put_direct(name, payload))
        })
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        metrics::observe(
            &self.volume_metrics,
            Self::volume_stage(name, false),
            || {
                let name = *name;
                self.read_request_io(
                    ReadRequest::Whole(name),
                    Self::read_class(&name),
                    move |store| store.get_direct(&name),
                )
            },
        )
    }
    fn get_range(
        &self,
        name: &ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        metrics::observe(
            &self.volume_metrics,
            Self::volume_stage(name, false),
            || {
                let name = *name;
                self.read_request_io(
                    ReadRequest::Range(name, offset_bytes, length_bytes),
                    Self::read_class(&name),
                    move |store| store.get_range_direct(&name, offset_bytes, length_bytes),
                )
            },
        )
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        metrics::observe(
            &self.volume_metrics,
            Self::volume_stage(name, false),
            || {
                if !self.cloud_folder {
                    return self.io(|| self.get_to_writer_direct(name, output));
                }
                self.check_authorization()?;
                enum Message {
                    Chunk(Vec<u8>),
                    Done(ObjectStoreResult<bool>),
                }
                struct ChannelWriter(std::sync::mpsc::SyncSender<Message>);
                impl Write for ChannelWriter {
                    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                        self.0
                            .send(Message::Chunk(bytes.to_vec()))
                            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                        Ok(bytes.len())
                    }
                    fn flush(&mut self) -> io::Result<()> {
                        Ok(())
                    }
                }
                let (send, receive) = std::sync::mpsc::sync_channel(1);
                let store = self.clone();
                let name = *name;
                let started = std::time::Instant::now();
                let deadline = started + self.read_timeout;
                let pending = self
                    .read_gate
                    .acquire(ReadRequest::Stream(name), deadline)?;
                let class = Self::read_class(&name);
                super::cloud_folder::spawn_read(class, deadline, move || {
                    let _pending = pending;
                    let mut writer = ChannelWriter(send.clone());
                    let result = store.check_authorization().and_then(|()| {
                        store.before_read();
                        store.map_result(store.get_to_writer_direct(&name, &mut writer))
                    });
                    let _ = send.send(Message::Done(result));
                })?;
                loop {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    match receive.recv_timeout(remaining).map_err(|error| {
                if matches!(error, std::sync::mpsc::RecvTimeoutError::Timeout) {
                    super::cloud_folder::record_result_timeout(class);
                }
                let diagnostics = super::cloud_folder::cloud_read_diagnostics();
                let pool = match class {
                    ReadClass::Content => diagnostics.content,
                    ReadClass::Metadata => diagnostics.metadata,
                };
                tracing::warn!(
                    error_code = "cloud_stream_worker_incomplete",
                    receive_status = ?error,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    timeout_ms = self.read_timeout.as_millis() as u64,
                    active_workers_count = pool.active_workers_count,
                    oldest_active_worker_age_ms = pool.oldest_active_worker_age_ms.unwrap_or(0),
                    "Cloud streaming read did not complete before the deadline"
                );
                ObjectStoreError::ContentUnavailable
            })? {
                Message::Chunk(bytes) => output.write_all(&bytes)?,
                Message::Done(result) => return result,
            }
                }
            },
        )
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        metrics::observe(&self.volume_metrics, Stage::List, || {
            self.io(|| self.list_direct(prefix, after, page_size))
        })
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        DIRECTORY_DELETE_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        self.io(|| self.delete_direct(name))
    }
    fn supports_range(&self) -> bool {
        true
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        metrics::observe(&self.volume_metrics, Stage::MetadataRead, || {
            self.read_io(ReadClass::Metadata, |store| store.read_descriptor_direct())
        })
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        let layout = cipherfs::core::format::StoreDescriptor::parse(bytes)
            .map_err(|_| ObjectStoreError::InvalidConfiguration("invalid store descriptor"))?
            .layout();
        let result = metrics::observe(&self.volume_metrics, Stage::MetadataWrite, || {
            self.io(|| self.create_descriptor_direct(bytes))
        })?;
        if matches!(result, PutResult::Created) {
            *self
                .layout_cache
                .lock()
                .map_err(|_| ObjectStoreError::Transport("store layout cache poisoned"))? =
                Some(layout);
        }
        Ok(result)
    }
}
