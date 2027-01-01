//! Runtime inode identities over stable file identities.
//!
//! A handle refers to a `FileId`, so moves and remote edits keep it attached.
//! When the file is deleted (here or remotely) the handle keeps the last
//! content as a private pinned body and never resurrects a path. Owners never
//! acquire the Vault lock when reclaiming their pins; closed entries are swept
//! by the next operation under the lock. A dirty open description publishes at
//! its explicit release or last-clone drop barrier.
//!
//! Each runtime body holds process-local CAS pins per occurrence. Pins never
//! enter durable occurrence counts. Independent readers remain protected while
//! unlinked handles replace their private bodies.

use super::{
    ContentBody, Error, FileInfo, LiveFile, Located, Result, UnitKeys, Vault, VaultInner,
    history::last_content, local_entries, range, release_runtime_units,
};
use crate::core::index::{FileId, VersionId};
use crate::core::storage::metadata_store::TxRead;
pub(super) mod buffering;
use buffering::BufferedWrite;
use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex, Weak},
};

/// Opaque open file identity. Clones share one private write description.
/// The last clone publishes dirty bytes when dropped. Use an explicit flush,
/// fsync or release to observe publication errors before closing the description.
#[derive(Clone)]
pub struct VaultFileHandle {
    owner: Arc<HandleOwner>,
    write: Arc<Mutex<BufferedWrite>>,
    vault: Vault,
    _release: Option<Arc<buffering::ReleaseOnDrop>>,
}

impl std::fmt::Debug for VaultFileHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultFileHandle")
            .field("inode_id", &self.owner.inode_id)
            .finish_non_exhaustive()
    }
}

struct HandleOwner {
    inner: Arc<Mutex<VaultInner>>,
    content_activity: Arc<super::content_activity::ContentActivity>,
    inode_id: u64,
    audit_id: crate::core::audit::AuditId,
    live: Arc<super::AccessState>,
    io: Arc<super::streaming::WriteAdmission>,
    /// Keep the current read pin alive between range requests on this inode.
    read_pin: Mutex<Option<CachedReadPin>>,
    /// Where a read continuing the previous one on this inode starts; such a
    /// sequential read asks the stores to fetch the content ahead of it.
    next_read_offset_bytes: std::sync::atomic::AtomicU64,
}

struct CachedReadPin {
    body: Arc<ContentBody>,
    owner: Arc<HandleOwner>,
}

impl Drop for HandleOwner {
    fn drop(&mut self) {
        // Weak owners are already closed here. Wake a worker without taking
        // the Vault lock so it can sweep the registry and enforce the budget.
        self.content_activity.notify();
    }
}

pub(super) struct HandleEntry {
    /// Pinned content.
    snapshot: Arc<ContentBody>,
    /// Immutable content represented by the body, distinct from a later tombstone.
    audit_content_version: Option<VersionId>,
    /// Original file identity.
    file: FileId,
    /// Whether the handle still follows its file.
    linked: bool,
    /// Immutable historical or conflict view; mutations are refused.
    read_only: bool,
    /// The file is a local-only entry rather than a shared file.
    local: bool,
    /// Last known path.
    path: String,
    /// Version the snapshot was taken from.
    version: VersionId,
    /// Runtime reservation until the first complete body is published.
    provisional_identity: Option<crate::core::index::ObjectIdentity>,
    owner: Weak<HandleOwner>,
}

#[derive(Default)]
pub(super) struct HandleRegistry {
    next_inode_id: u64,
    by_file: HashMap<FileId, u64>,
    pub(super) entries: HashMap<u64, HandleEntry>,
    descriptions: Vec<(Weak<HandleOwner>, Weak<Mutex<BufferedWrite>>)>,
}

/// Snapshot hashes include immutable views, transient reads and orphan writes.
pub(super) fn snapshot_hashes(inner: &VaultInner) -> Vec<[u8; 32]> {
    inner
        .handles
        .entries
        .values()
        .filter(|e| e.owner.strong_count() > 0)
        .flat_map(|e| e.snapshot.units.iter().map(|u| u.id))
        .collect()
}

/// Release pins of handles whose last owner was dropped.
pub(super) fn collect_closed_locked(inner: &mut VaultInner) {
    let closed: Vec<_> = inner
        .handles
        .entries
        .iter()
        .filter_map(|(identity, entry)| (entry.owner.strong_count() == 0).then_some(*identity))
        .collect();
    for identity in closed {
        if let Some(entry) = inner.handles.entries.remove(&identity) {
            if entry.linked && inner.handles.by_file.get(&entry.file) == Some(&identity) {
                inner.handles.by_file.remove(&entry.file);
            }
            release_runtime_units(&inner.cas, &entry.snapshot.units);
        }
    }
}

/// Seal revokes live owners as well as already closed entries. Old handles keep
/// their revoked generation token and never reuse a freshly unsealed registry.
pub(super) fn revoke_all_locked(inner: &mut VaultInner) {
    buffering::revoke_locked(inner);
    inner.handles.by_file.clear();
    for (_, entry) in std::mem::take(&mut inner.handles.entries) {
        release_runtime_units(&inner.cas, &entry.snapshot.units);
    }
}

fn entry_mut(inner: &mut VaultInner, identity: u64) -> Result<&mut HandleEntry> {
    inner
        .handles
        .entries
        .get_mut(&identity)
        .ok_or_else(|| Error::Corrupted("Open handle registry entry is missing".into()))
}

/// Re-pin when the file's shown version changed; detach when it was deleted.
fn refresh_locked(inner: &mut VaultInner, identity: u64) -> Result<()> {
    let (file, linked, version) = {
        let entry = entry_mut(inner, identity)?;
        (entry.file, entry.linked, entry.version)
    };
    if !linked {
        return Ok(());
    }
    if entry_mut(inner, identity)?.provisional_identity.is_some() {
        let published = if entry_mut(inner, identity)?.local {
            local_entries::by_id(&inner.db.read()?, &file)?.is_some()
        } else {
            inner.db.read()?.file_state(&file)?.is_some()
        };
        if !published {
            return Ok(());
        }
        entry_mut(inner, identity)?.provisional_identity = None;
    }
    if entry_mut(inner, identity)?.local {
        return refresh_local_locked(inner, identity);
    }
    let tx = inner.db.read()?;
    let Some(state) = tx.file_state(&file)? else {
        return Ok(());
    };
    if !state.deleted && state.heads.len() == 1 && state.current == version {
        return Ok(());
    }
    let shown = if state.deleted {
        None
    } else {
        Some(super::shown_version(&tx, &state)?)
    };
    if shown
        .as_ref()
        .map_or(state.current, |shown| shown.record.id)
        == version
    {
        return Ok(());
    }
    let replacement = if state.deleted {
        last_content(&tx, &file, &state.heads)?
    } else {
        shown
    };
    drop(tx);
    let mut next = None;
    if let Some(stored) = replacement {
        if stored.record.id != version {
            if let Some(body) = stored.record.content() {
                next = Some((validated_body(body.clone())?, stored.record.id));
            }
        }
    }
    if let Some((body, _)) = &next {
        super::pin_runtime_units(&inner.cas, &body.units)?;
    }
    let entry = entry_mut(inner, identity)?;
    let released = next.as_ref().map(|_| entry.snapshot.clone());
    entry.path = state.path.clone();
    if let Some((body, id)) = next {
        entry.version = id;
        entry.audit_content_version = Some(id);
        entry.snapshot = body;
    }
    if state.deleted {
        entry.linked = false;
        entry.version = state.current;
        if inner.handles.by_file.get(&file) == Some(&identity) {
            inner.handles.by_file.remove(&file);
        }
    }
    if let Some(previous) = released {
        release_runtime_units(&inner.cas, &previous.units);
    }
    Ok(())
}

/// Re-pin a handle on a local-only file whose content changed or detach it
/// when the entry was deleted; the last content stays readable.
fn refresh_local_locked(inner: &mut VaultInner, identity: u64) -> Result<()> {
    let (file, version) = {
        let entry = entry_mut(inner, identity)?;
        (entry.file, entry.version)
    };
    let current = local_entries::by_id(&inner.db.read()?, &file)?;
    let Some(current) = current else {
        let entry = entry_mut(inner, identity)?;
        entry.linked = false;
        if inner.handles.by_file.get(&file) == Some(&identity) {
            inner.handles.by_file.remove(&file);
        }
        return Ok(());
    };
    let next_version = current.version();
    let next_body = match &current.body {
        Some(body) if next_version != version => {
            let body = validated_body(body.clone())?;
            super::pin_runtime_units(&inner.cas, &body.units)?;
            Some(body)
        }
        _ => None,
    };
    let entry = entry_mut(inner, identity)?;
    entry.path = current.path.clone();
    let released = next_body.map(|body| {
        entry.version = next_version;
        entry.audit_content_version = Some(next_version);
        std::mem::replace(&mut entry.snapshot, body)
    });
    if let Some(previous) = released {
        release_runtime_units(&inner.cas, &previous.units);
    }
    Ok(())
}

/// An immutable read pin, released by the next sweep after it is dropped.
pub(super) struct ReadSnapshot {
    body: Arc<ContentBody>,
    /// The committed version the body is, whose page table the vault keeps
    /// across snapshots; `None` for a body not yet published.
    page_key: Option<super::range::PageKey>,
    page_tables: Arc<super::range::PageOffsetCache>,
    /// The page table of a body with no version, built on its first range read.
    pages: std::sync::OnceLock<Option<super::range::PageOffsets>>,
    cas: Arc<crate::core::ContentAddressedStorage>,
    unit_cache: Arc<super::unit_cache::UnitPlaintextCache>,
    // Bulk export pins the entire immutable selection, but derives one body's
    // content keys only while streaming it. Ordinary reads retain eager keys.
    keys: Option<UnitKeys>,
    owner: Arc<HandleOwner>,
}

impl ReadSnapshot {
    pub(super) fn size_bytes(&self) -> u64 {
        self.body.size
    }

    fn check_unlocked(&self) -> Result<()> {
        let inner = self
            .owner
            .inner
            .lock()
            .map_err(|_| Error::Locked("Failed to acquire vault lock".into()))?;
        inner.check().and_then(|()| self.owner.live.check())
    }

    pub(super) fn read_range_to_writer<W: Write>(
        &self,
        offset_bytes: u64,
        length_bytes: u64,
        writer: &mut W,
    ) -> Result<u64> {
        let performance = crate::core::performance::READ.begin();
        crate::core::audit::scope::range(offset_bytes, length_bytes);
        let admission = self.owner.io.admit()?;
        let deferred_keys = if self.keys.is_none() {
            let inner = self
                .owner
                .inner
                .lock()
                .map_err(|_| Error::Locked("Failed to acquire vault lock".into()))?;
            inner.check()?;
            self.owner.live.check()?;
            Some(inner.unit_keys(&self.body)?)
        } else {
            None
        };
        let keys = self
            .keys
            .as_ref()
            .or(deferred_keys.as_ref())
            .ok_or_else(|| Error::Corrupted("Read snapshot keys missing".into()))?;
        let cached = self
            .page_key
            .and_then(|key| self.page_tables.get(key, &self.body));
        let expected_offset_bytes = self.owner.next_read_offset_bytes.swap(
            offset_bytes.saturating_add(length_bytes),
            std::sync::atomic::Ordering::Relaxed,
        );
        // NFS clients keep several reads in flight, so the next in-order read
        // may arrive a little before or after the previous one ends.
        let sequential =
            offset_bytes.abs_diff(expected_offset_bytes) <= range::SEQUENTIAL_SLACK_BYTES;
        let mut metered = crate::core::performance::ReadWriter(writer);
        let mut observed = crate::core::audit::scope::CountingWriter::new(&mut metered);
        let result = range::read_snapshot_range_to_writer(
            &self.cas,
            &self.unit_cache,
            &self.body,
            cached.as_deref().or_else(|| {
                self.pages
                    .get_or_init(|| super::range::PageOffsets::of(&self.body))
                    .as_ref()
            }),
            keys,
            offset_bytes,
            length_bytes,
            sequential,
            &mut observed,
            || self.check_unlocked(),
        );
        crate::core::audit::scope::output(
            observed.written(),
            crate::core::audit::AuditCountAccuracy::ExactAtBoundary,
        );
        performance.finish(result.is_ok(), 0);
        drop(admission);
        // Cache hits update LRU too, and a failed read may have cached a prefix.
        self.owner.content_activity.notify();
        result
    }

    pub(super) fn read_to_writer<W: Write>(&self, writer: &mut W) -> Result<u64> {
        self.read_range_to_writer(0, self.size_bytes(), writer)
    }
}

fn next_identity(inner: &mut VaultInner) -> Result<u64> {
    let identity = inner
        .handles
        .next_inode_id
        .checked_add(1)
        .ok_or_else(|| Error::Corrupted("Runtime inode identity exhausted".into()))?;
    inner.handles.next_inode_id = identity;
    Ok(identity)
}

fn validated_body(body: ContentBody) -> Result<Arc<ContentBody>> {
    body.validate()?;
    Ok(Arc::new(body))
}

/// Pin `body` for a read that runs outside the vault lock.
pub(super) fn capture_read_snapshot_locked(
    inner: &mut VaultInner,
    shared_inner: &Arc<Mutex<VaultInner>>,
    body: &ContentBody,
) -> Result<ReadSnapshot> {
    collect_closed_locked(inner);
    pin_read_snapshot_locked(inner, shared_inner, validated_body(body.clone())?, true)
}

/// Capture a whole selection under one lock without sweeping the registry
/// once per file. Every returned body stays immutable and pinned independently;
/// content keys are derived one body at a time under the captured unlock generation.
pub(super) fn capture_read_snapshots_locked(
    inner: &mut VaultInner,
    shared_inner: &Arc<Mutex<VaultInner>>,
    bodies: impl IntoIterator<Item = ContentBody>,
) -> Result<Vec<ReadSnapshot>> {
    collect_closed_locked(inner);
    bodies
        .into_iter()
        .map(|body| pin_read_snapshot_locked(inner, shared_inner, validated_body(body)?, false))
        .collect()
}

fn pin_read_snapshot_locked(
    inner: &mut VaultInner,
    shared_inner: &Arc<Mutex<VaultInner>>,
    body: Arc<ContentBody>,
    retain_keys: bool,
) -> Result<ReadSnapshot> {
    pin_read_snapshot_with_cache(inner, shared_inner, body, retain_keys, None)
}

fn pin_read_snapshot_with_cache(
    inner: &mut VaultInner,
    shared_inner: &Arc<Mutex<VaultInner>>,
    body: Arc<ContentBody>,
    retain_keys: bool,
    reader: Option<&HandleOwner>,
) -> Result<ReadSnapshot> {
    // A unit's epoch is known only from where its ciphertext lies; a unit
    // under an epoch this device does not hold fails when it is opened.
    let keys = if retain_keys {
        Some(inner.unit_keys(&body)?)
    } else {
        None
    };
    let owner = if let Some(reader) = reader {
        let mut cached = reader
            .read_pin
            .lock()
            .map_err(|_| Error::Locked("Handle read pin lock poisoned".into()))?;
        let held = cached
            .as_mut()
            .filter(|held| Arc::ptr_eq(&held.body, &body));
        match held {
            Some(held) => held.owner.clone(),
            _ => {
                let owner = register_read_pin(inner, shared_inner, &body)?;
                *cached = Some(CachedReadPin {
                    body: body.clone(),
                    owner: owner.clone(),
                });
                owner
            }
        }
    } else {
        register_read_pin(inner, shared_inner, &body)?
    };
    Ok(ReadSnapshot {
        body,
        page_key: None,
        page_tables: inner.page_tables.clone(),
        pages: std::sync::OnceLock::new(),
        cas: inner.cas.clone(),
        unit_cache: inner.unit_cache.clone(),
        keys,
        owner,
    })
}

fn register_read_pin(
    inner: &mut VaultInner,
    shared_inner: &Arc<Mutex<VaultInner>>,
    body: &Arc<ContentBody>,
) -> Result<Arc<HandleOwner>> {
    let identity = next_identity(inner)?;
    let audit_id = crate::core::audit::AuditId::random()?;
    super::pin_runtime_units(&inner.cas, &body.units)?;
    let owner = Arc::new(HandleOwner {
        inner: shared_inner.clone(),
        content_activity: inner.content_activity.clone(),
        inode_id: identity,
        audit_id,
        live: inner.content_access_live.clone(),
        io: inner.content_io.clone(),
        read_pin: Mutex::default(),
        next_read_offset_bytes: std::sync::atomic::AtomicU64::new(0),
    });
    inner.handles.entries.insert(
        identity,
        HandleEntry {
            snapshot: body.clone(),
            audit_content_version: None,
            file: FileId([0; 16]),
            linked: false,
            read_only: true,
            local: false,
            path: String::new(),
            version: VersionId([0; 32]),
            provisional_identity: None,
            owner: Arc::downgrade(&owner),
        },
    );
    Ok(owner)
}

fn live_by_file(inner: &VaultInner, file: &FileId) -> Result<Option<LiveFile>> {
    let tx = inner.db.read()?;
    let Some(state) = tx.file_state(file)? else {
        return Ok(None);
    };
    if state.deleted {
        return Ok(None);
    }
    let current = super::shown_version(&tx, &state)?;
    Ok(Some(LiveFile {
        file: *file,
        state,
        current,
    }))
}

fn reserved_owner(inner: &VaultInner, path: &str) -> Option<Arc<HandleOwner>> {
    inner.handles.entries.values().find_map(|entry| {
        (entry.linked && entry.path == path && entry.provisional_identity.is_some())
            .then(|| entry.owner.upgrade())
            .flatten()
    })
}

pub(super) fn reserved_identity(
    inner: &VaultInner,
    path: &str,
) -> Option<(FileId, crate::core::index::ObjectIdentity)> {
    inner.handles.entries.values().find_map(|entry| {
        (entry.linked && entry.path == path && entry.owner.strong_count() != 0)
            .then(|| {
                entry
                    .provisional_identity
                    .clone()
                    .map(|identity| (entry.file, identity))
            })
            .flatten()
    })
}

impl Vault {
    fn reserve_handle(&self, inner: &mut VaultInner, path: &str) -> Result<VaultFileHandle> {
        inner.require_enrollment_anchor()?;
        let (file, identity) = inner.new_path_identity(crate::core::index::EntryKind::File)?;
        let inode_id = next_identity(inner)?;
        let body = validated_body(inner.new_body(inner.clock.now_ns(), false))?;
        let local = inner.places_local_only(path, false, super::Publish::Rules)?;
        let owner = Arc::new(HandleOwner {
            inner: self.inner.clone(),
            content_activity: inner.content_activity.clone(),
            inode_id,
            audit_id: crate::core::audit::AuditId::random()?,
            live: inner.content_access_live.clone(),
            io: inner.content_io.clone(),
            read_pin: Mutex::default(),
            next_read_offset_bytes: std::sync::atomic::AtomicU64::new(0),
        });
        inner.handles.entries.insert(
            inode_id,
            HandleEntry {
                snapshot: body,
                audit_content_version: None,
                file,
                linked: true,
                read_only: false,
                local,
                path: path.to_owned(),
                version: VersionId([0; 32]),
                provisional_identity: Some(identity),
                owner: Arc::downgrade(&owner),
            },
        );
        inner.handles.by_file.insert(file, inode_id);
        let handle = self.new_description(inner, owner);
        handle
            .write
            .lock()
            .map_err(|_| Error::Locked("Handle write lock poisoned".into()))?
            .initialize(inner, &handle.owner)?;
        Ok(handle)
    }

    /// Open an existing regular file and retain its runtime inode identity.
    pub fn open_file_handle(&self, path: &str) -> Result<VaultFileHandle> {
        self.audited(crate::core::audit::AuditOperation::Open, || {
            self.open_file_handle_with_options(path, false, false, false)
        })
    }

    /// Atomically open/create/truncate and pin a file in one Vault lock.
    /// `exclusive` applies when `create` is true. Without `create`, a missing
    /// path fails even when truncation was requested.
    pub fn open_file_handle_with_options(
        &self,
        path: &str,
        create: bool,
        exclusive: bool,
        truncate: bool,
    ) -> Result<VaultFileHandle> {
        self.audited(crate::core::audit::AuditOperation::Open, || {
            let mut inner = self.lock_inner()?;
            let path = if create {
                super::destination_path(&inner, path)?
            } else {
                super::existing_path(&inner, path)?
            };
            collect_closed_locked(&mut inner);
            let located = inner.locate_file(&path)?;
            let reserved = reserved_owner(&inner, &path);
            if create && exclusive && (located.is_some() || reserved.is_some()) {
                return Err(Error::already_exists(&path));
            }
            // A new or truncated file can only be published with staging space;
            // refuse it at open, where every caller and mount sees the error.
            let creates = create && located.is_none() && reserved.is_none();
            if (creates || truncate) && !inner.staging_space.admits_writes()? {
                return Err(Error::StorageFull);
            }
            let handle = if let Some(located) = located {
                self.open_located_handle(&mut inner, located)?
            } else if let Some(owner) = reserved {
                self.new_description(&mut inner, owner)
            } else if create {
                if local_entries::by_path(&inner.db.read()?, &path)?
                    .is_some_and(|entry| entry.is_directory())
                {
                    return Err(Error::IsDirectory);
                }
                self.reserve_handle(&mut inner, &path)?
            } else {
                return inner
                    .locate_or_not_found(&path)
                    .and_then(|located| self.open_located_handle(&mut inner, located));
            };
            drop(inner);
            if truncate {
                handle.truncate(0)?;
            }
            Ok(handle)
        })
    }

    /// Open the selected identity atomically, including a path-shadowed file.
    /// The returned handle follows that identity across moves and never aliases
    /// a different file that later reuses its path.
    pub fn open_file_id_handle(&self, file: &FileId) -> Result<VaultFileHandle> {
        self.audited(crate::core::audit::AuditOperation::Open, || {
            let mut inner = self.lock_inner()?;
            collect_closed_locked(&mut inner);
            let located = inner.locate_file_id(file)?;
            self.open_located_handle(&mut inner, located)
        })
    }

    fn open_located_handle(
        &self,
        inner: &mut VaultInner,
        located: Located,
    ) -> Result<VaultFileHandle> {
        let (file, body, entry_path, version, local) = match &located {
            Located::Shared(live) => (
                live.file,
                live.body()?.clone(),
                live.state.path.clone(),
                live.current.record.id,
                false,
            ),
            Located::Local(entry) => (
                entry.id,
                located.body()?.clone(),
                entry.path.clone(),
                entry.version(),
                true,
            ),
        };
        crate::core::audit::scope::observe(Some(file), Some(version), None, Some(body.size));
        if let Some(identity) = inner.handles.by_file.get(&file).copied() {
            if let Some(owner) = inner
                .handles
                .entries
                .get(&identity)
                .and_then(|entry| entry.owner.upgrade())
            {
                crate::core::audit::scope::handle(owner.audit_id);
                return Ok(self.new_description(inner, owner));
            }
        }
        let body = validated_body(body)?;
        let identity = next_identity(inner)?;
        let audit_id = crate::core::audit::AuditId::random()?;
        super::pin_runtime_units(&inner.cas, &body.units)?;
        let owner = Arc::new(HandleOwner {
            inner: self.inner.clone(),
            content_activity: inner.content_activity.clone(),
            inode_id: identity,
            audit_id,
            live: inner.content_access_live.clone(),
            io: inner.content_io.clone(),
            read_pin: Mutex::default(),
            next_read_offset_bytes: std::sync::atomic::AtomicU64::new(0),
        });
        inner.handles.entries.insert(
            identity,
            HandleEntry {
                snapshot: body,
                audit_content_version: Some(version),
                file,
                linked: true,
                read_only: false,
                local,
                path: entry_path,
                version,
                provisional_identity: None,
                owner: Arc::downgrade(&owner),
            },
        );
        inner.handles.by_file.insert(file, identity);
        crate::core::audit::scope::handle(owner.audit_id);
        Ok(self.new_description(inner, owner))
    }

    /// Pin one known content head at a path as an immutable, read-only handle.
    /// It stays readable if the conflict is resolved while the handle is open.
    /// A matching current local-only version can also be pinned.
    pub fn open_head_handle(&self, path: &str, version: &VersionId) -> Result<VaultFileHandle> {
        self.audited(crate::core::audit::AuditOperation::Open, || {
            let mut inner = self.lock_inner()?;
            let path = super::existing_path(&inner, path)?;
            collect_closed_locked(&mut inner);
            let (file, body, local) = {
                let tx = inner.db.read()?;
                if let Some(entry) = local_entries::by_path(&tx, &path)?
                    .filter(|entry| entry.version() == *version && !entry.is_directory())
                {
                    (
                        entry.id,
                        entry.body.ok_or_else(|| Error::not_found(&path))?,
                        true,
                    )
                } else {
                    let stored = tx.version(version)?.ok_or_else(|| {
                        Error::ConflictError("Version is not a head at this path".into())
                    })?;
                    let state = tx
                        .file_state(&stored.record.file)?
                        .filter(|state| state.path == path && state.heads.contains(version))
                        .ok_or_else(|| {
                            Error::ConflictError("Version is not a head at this path".into())
                        })?;
                    let body =
                        stored.record.content().cloned().ok_or_else(|| {
                            Error::InvalidConfig("A deletion has no content".into())
                        })?;
                    if state.deleted {
                        return Err(Error::ConflictError("The selected file is deleted".into()));
                    }
                    (stored.record.file, body, false)
                }
            };
            crate::core::audit::scope::observe(Some(file), Some(*version), None, Some(body.size));
            let body = validated_body(body)?;
            let identity = next_identity(&mut inner)?;
            let audit_id = crate::core::audit::AuditId::random()?;
            super::pin_runtime_units(&inner.cas, &body.units)?;
            let owner = Arc::new(HandleOwner {
                inner: self.inner.clone(),
                content_activity: inner.content_activity.clone(),
                inode_id: identity,
                audit_id,
                live: inner.content_access_live.clone(),
                io: inner.content_io.clone(),
                read_pin: Mutex::default(),
                next_read_offset_bytes: std::sync::atomic::AtomicU64::new(0),
            });
            inner.handles.entries.insert(
                identity,
                HandleEntry {
                    snapshot: body,
                    audit_content_version: Some(*version),
                    file,
                    linked: false,
                    read_only: true,
                    local,
                    path,
                    version: *version,
                    provisional_identity: None,
                    owner: Arc::downgrade(&owner),
                },
            );
            crate::core::audit::scope::handle(owner.audit_id);
            Ok(self.new_description(&mut inner, owner))
        })
    }

    /// Sweep handles whose last owner was closed, releasing their pins.
    pub fn collect_closed_file_handles(&self) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Close, || {
            let mut inner = self.lock_inner()?;
            collect_closed_locked(&mut inner);
            Ok(())
        })
    }
}

impl VaultFileHandle {
    fn audited<T>(
        &self,
        operation: crate::core::audit::AuditOperation,
        work: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let mut scope = super::audit::handle_scope(&self.owner.inner, operation)?;
        let result = scope.run(|| {
            crate::core::audit::scope::handle(self.owner.audit_id);
            work()
        });
        scope.finish(&result)?;
        result
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, VaultInner>> {
        let inner = self
            .owner
            .inner
            .lock()
            .map_err(|_| Error::Locked("Failed to acquire lock".into()))?;
        inner.check()?;
        self.owner.live.check()?;
        Ok(inner)
    }

    fn mutate(
        &self,
        offset_bytes: Option<u64>,
        data: Option<&[u8]>,
        truncated_size_bytes: Option<u64>,
    ) -> Result<u64> {
        self.buffer_mutation(offset_bytes, data, truncated_size_bytes)
    }

    /// Patch this inode without recreating a path after unlink or replacement.
    pub fn write_range(&self, offset_bytes: u64, data: &[u8]) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Write, || {
            self.mutate(Some(offset_bytes), Some(data), None)
                .map(|_| ())
        })
    }

    /// Append and derive EOF in one locked operation, including orphaned files.
    pub fn append(&self, data: &[u8]) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Append, || {
            self.mutate(None, Some(data), None)
        })
    }

    /// Change this inode's length, authenticating touched and removed units.
    pub fn truncate(&self, size_bytes: u64) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Truncate, || {
            self.mutate(Some(0), None, Some(size_bytes)).map(|_| ())
        })
    }

    /// Query this inode even after its last name is removed. Heads are listed
    /// only through the vault's path APIs.
    pub fn info(&self) -> Result<FileInfo> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let buffered = self.buffered_info()?;
            let mut inner = self.lock()?;
            refresh_locked(&mut inner, self.owner.inode_id)?;
            let entry = entry_mut(&mut inner, self.owner.inode_id)?;
            crate::core::audit::scope::observe(
                Some(entry.file),
                Some(entry.version),
                None,
                Some(entry.snapshot.size),
            );
            Ok(FileInfo {
                path: entry.path.clone(),
                file: entry.file,
                version: entry.version,
                size: buffered.map_or(entry.snapshot.size, |(size, _)| size),
                mtime_ns: buffered.map_or(entry.snapshot.mtime_ns, |(_, mtime)| mtime),
                executable: entry.snapshot.executable,
                // Scheme 1 is the only content scheme; it uses XChaCha20-Poly1305.
                encryption: crate::core::crypto::EncryptionAlgorithm::XChaCha20Poly1305,
                heads: Vec::new(),
                conflict_count: 0,
                local_only: entry.local,
                content_type: entry.snapshot.content_type.clone(),
                attributes: entry.snapshot.attributes.clone(),
            })
        })
    }

    /// Whether this inode still follows a live file.
    pub fn is_linked(&self) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let mut inner = self.lock()?;
            refresh_locked(&mut inner, self.owner.inode_id)?;
            Ok(entry_mut(&mut inner, self.owner.inode_id)?.linked)
        })
    }

    /// True for duplicate opens/clones of the same runtime inode.
    pub fn is_same_inode(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.owner, &other.owner)
    }

    pub(super) fn read_snapshot(&self) -> Result<ReadSnapshot> {
        if let Some(snapshot) = self.buffered_snapshot()? {
            return Ok(snapshot);
        }
        let mut inner = self.lock()?;
        collect_closed_locked(&mut inner);
        refresh_locked(&mut inner, self.owner.inode_id)?;
        crate::core::audit::scope::handle(self.owner.audit_id);
        let entry = entry_mut(&mut inner, self.owner.inode_id)?;
        crate::core::audit::scope::observe(
            Some(entry.file),
            entry.audit_content_version,
            None,
            Some(entry.snapshot.size),
        );
        let (body, file, version) = (
            entry.snapshot.clone(),
            entry.file,
            entry.audit_content_version,
        );
        inner.note_server_read(file)?;
        let page_key = version.map(|version| super::range::PageKey::new(version, &body));
        let mut snapshot = pin_read_snapshot_with_cache(
            &mut inner,
            &self.owner.inner,
            body,
            true,
            Some(&self.owner),
        )?;
        snapshot.page_key = page_key;
        Ok(snapshot)
    }

    /// Stream a captured inode version while fetching ciphertext outside the vault lock.
    pub fn read_to_writer<W: Write>(&self, mut writer: W) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Read, || {
            let snapshot = self.read_snapshot()?;
            snapshot.read_to_writer(&mut writer)
        })
    }

    /// Authenticate selected units outside the vault lock; a concurrent
    /// mutation or unlink cannot change the captured read version.
    pub fn read_range_to_writer<W: Write>(
        &self,
        offset_bytes: u64,
        length_bytes: u64,
        mut writer: W,
    ) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Read, || {
            let snapshot = self.read_snapshot()?;
            snapshot.read_range_to_writer(offset_bytes, length_bytes, &mut writer)
        })
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;

    #[test]
    fn warmed_range_reads_recheck_expiry_after_an_admitted_release_changes() -> Result<()> {
        use crate::core::storage::anchor_locks;

        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.write_file("file", b"old content")?;
        let units = vault.content_units("file")?;
        assert_eq!(units.len(), 1);
        let unit = units[0];
        let ciphertext = vault.get_cached_ciphertext(&unit)?.ok_or(Error::Aborted)?;
        let pack = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        vault.flush_pending_records()?;
        let handle = vault.open_file_handle("file")?;
        let read = || -> Result<Vec<u8>> {
            let mut bytes = Vec::new();
            handle.read_range_to_writer(0, 3, &mut bytes)?;
            Ok(bytes)
        };
        assert_eq!(read()?, b"old");
        assert_eq!(read()?, b"old");
        let anchor = [0x37; 32];
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            anchor_locks::put_fences(&tx, anchor, &[pack.locator.pack])?;
            anchor_locks::release_admitted(&tx, anchor)?;
            tx.commit()?;
        }
        // Multi-store read availability (`FORMAT.md §5.4`): while the authenticated
        // pack bytes are physically present, reads succeed even after release.
        assert_eq!(read()?, b"old");
        // Publishing a replacement location keeps reads succeeding too.
        assert!(vault.append_remote_pack_unit(unit, &ciphertext)?.is_empty());
        let replacement = vault.flush_repair_pack()?.ok_or(Error::Aborted)?;
        let replacement_name = replacement.locator.pack;
        assert_ne!(replacement_name, pack.locator.pack);
        vault.publish_pack_slot(replacement.prepared, vec![replacement.locator])?;
        vault.flush_pending_records()?;
        assert_eq!(read()?, b"old");
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            anchor_locks::put_fences(&tx, anchor, &[replacement_name])?;
            tx.commit()?;
        }
        assert_eq!(read()?, b"old");
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            anchor_locks::unrelease_admitted(&tx, anchor)?;
            tx.commit()?;
        }
        assert_eq!(read()?, b"old");
        Ok(())
    }

    #[test]
    fn successive_read_snapshots_share_the_immutable_body_until_the_version_changes() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.write_file("file", b"old content")?;
        vault.flush_pending_records()?;
        let handle = vault.open_file_handle("file")?;
        let previous_owner = Arc::downgrade(&handle.read_snapshot()?.owner);
        let first = handle.read_snapshot()?;
        assert!(Weak::ptr_eq(&previous_owner, &Arc::downgrade(&first.owner)));
        let second = handle.read_snapshot()?;
        assert!(Arc::ptr_eq(&first.body, &second.body));
        assert!(Arc::ptr_eq(&first.owner, &second.owner));

        vault.write_file("file", b"new content")?;
        vault.flush_pending_records()?;
        let next = handle.read_snapshot()?;
        assert!(!Arc::ptr_eq(&first.body, &next.body));
        assert!(!Arc::ptr_eq(&first.owner, &next.owner));
        let mut old = Vec::new();
        first.read_range_to_writer(0, 3, &mut old)?;
        assert_eq!(old, b"old");
        let mut new = Vec::new();
        next.read_range_to_writer(0, 3, &mut new)?;
        assert_eq!(new, b"new");
        Ok(())
    }

    #[test]
    fn warmed_ranges_of_a_synthetic_eight_tib_body_reuse_the_pin_and_page_table() -> Result<()> {
        use crate::core::index::{MAX_UNIT_PLAINTEXT_BYTES, manifest::MANIFEST_LEAF_MAX_UNITS};
        use crate::core::{VaultWriteOptions, chunking::ChunkingStrategy};

        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: MAX_UNIT_PLAINTEXT_BYTES as usize,
            },
            ..VaultWriteOptions::default()
        })?;
        vault.write_file("file", &vec![0x25; MAX_UNIT_PLAINTEXT_BYTES as usize])?;
        vault.flush_pending_records()?;
        {
            // Keep a release in the actual index so warmed reads exercise
            // expiry validation rather than its empty-index fast path.
            let unrelated =
                crate::core::PackId::new(vault.device_id()?, u64::MAX, [0x13; 32], 4096)?;
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            let anchor = [0x14; 32];
            crate::core::storage::anchor_locks::put_fences(
                &tx,
                anchor,
                &[crate::core::ObjectName::pack_slot(unrelated)],
            )?;
            crate::core::storage::anchor_locks::release_admitted(&tx, anchor)?;
            tx.commit()?;
        }
        let handle = vault.open_file_handle("file")?;
        let small = handle.read_snapshot()?;
        assert_eq!(small.body.units.len(), 1);
        let measure = |offset| -> Result<std::time::Duration> {
            let mut byte = [0; 1];
            let read = |byte: &mut [u8; 1]| -> Result<()> {
                assert_eq!(handle.read_range_to_writer(offset, 1, &mut byte[..])?, 1);
                assert_eq!(*byte, [0x25]);
                Ok(())
            };
            read(&mut byte)?;
            let start = std::time::Instant::now();
            for _ in 0..128 {
                read(&mut byte)?;
            }
            Ok(start.elapsed())
        };
        let small_elapsed = measure(0)?;
        let count = 1usize << 19;
        let mut synthetic = small.body.as_ref().clone();
        synthetic.units = vec![small.body.units[0]; count];
        synthetic.size = count as u64 * u64::from(MAX_UNIT_PLAINTEXT_BYTES);
        assert_eq!(synthetic.size, 8 << 40);
        {
            // The file has a multi-TiB logical body but needs only one actual
            // ciphertext unit. Exercise the regular open-handle read path.
            let mut inner = vault.lock_inner()?;
            let body = validated_body(synthetic)?;
            super::super::pin_runtime_units(&inner.cas, &body.units)?;
            let entry = entry_mut(&mut inner, handle.owner.inode_id)?;
            entry.linked = false;
            let previous = std::mem::replace(&mut entry.snapshot, body);
            release_runtime_units(&inner.cas, &previous.units);
        }
        let warm = handle.read_snapshot()?;
        let offset = (count - MANIFEST_LEAF_MAX_UNITS) as u64 * u64::from(MAX_UNIT_PLAINTEXT_BYTES);
        let large_elapsed = measure(offset)?;
        let another = handle.read_snapshot()?;
        assert!(Arc::ptr_eq(&warm.owner, &another.owner));
        assert!(Arc::ptr_eq(&warm.body, &another.body));
        assert_eq!(vault.lock_inner()?.page_tables.builds(), 1);
        println!(
            "128 warmed 1-byte reads with a released pack: 16 MiB {small_elapsed:?}, 8 TiB {large_elapsed:?}"
        );
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod export_key_tests {
    use super::*;

    #[test]
    fn bulk_read_snapshots_keep_locked_key_pages_independent_of_file_count() -> Result<()> {
        const NAME: &str = "core::vault::handles::export_key_tests::bulk_read_snapshots_keep_locked_key_pages_independent_of_file_count";
        if std::env::var("CIPHERFS_EXPORT_KEYS_CHILD").as_deref() != Ok(NAME) {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_EXPORT_KEYS_CHILD", NAME)
                .output()?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        fn locked_size() -> Result<u64> {
            std::fs::read_to_string("/proc/self/status")?
                .lines()
                .find_map(|line| {
                    line.strip_prefix("VmLck:")?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()
                })
                .map(|kb| kb * 1024)
                .ok_or_else(|| Error::Other("Locked memory counter unavailable".into()))
        }
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.write_file("selected", b"fixed export selection")?;
        let version = vault.head("selected")?.version;
        let before = locked_size()?;
        let page_size = region::page::size() as u64;
        let original = rustix::process::getrlimit(rustix::process::Resource::Memlock);
        rustix::process::setrlimit(
            rustix::process::Resource::Memlock,
            rustix::process::Rlimit {
                current: Some(before + 8 * page_size),
                maximum: original.maximum,
            },
        )
        .map_err(|_| Error::Other("Fixture memory limit unavailable".into()))?;
        let snapshots = {
            let mut inner = vault.lock_inner()?;
            let body = inner
                .db
                .read()?
                .version(&version)?
                .and_then(|v| v.record.content().cloned())
                .ok_or_else(|| Error::Other("Fixture body missing".into()))?;
            let snapshots =
                capture_read_snapshots_locked(&mut inner, &vault.inner, vec![body; 4096])?;
            assert!(locked_size()? <= before + 2 * page_size);
            snapshots
        };
        vault.write_file("selected", b"later body")?;
        for snapshot in [snapshots.first(), snapshots.last()].into_iter().flatten() {
            let mut output = Vec::new();
            snapshot.read_to_writer(&mut output)?;
            assert_eq!(output, b"fixed export selection");
        }
        vault.close()?;
        assert!(snapshots[0].read_to_writer(&mut Vec::new()).is_err());
        Ok(())
    }
}
