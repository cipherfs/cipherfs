//! Directory volume topology and lossless conversion of an existing store.

use crate::sync::VaultSyncEngine;
use crate::sync::object_store::{
    DirectoryObjectStore, Fetch, IndexAppendReport, IndexTail, ObjectName, ObjectPage, ObjectStore,
    ObjectStoreError, ObjectStoreLimits, ObjectStoreResult, PutResult,
};
use cipherfs::core::index::store_layout::StoreLayout;
pub use cipherfs::core::storage::volume_descriptor::{
    MAX_VOLUME_DESCRIPTOR_BYTES, VOLUME_DESCRIPTOR_NAME, VolumeDescriptor, VolumeId, VolumeMember,
};
use cipherfs::core::{
    Error, Result, StoreId, Vault,
    storage::{StoreConfig, StoreLocation, VolumeConfig},
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::Path,
};

/// Read only the bounded root descriptor. An absent file is not a new volume.
pub fn read_volume_descriptor(path: &Path) -> Result<Option<VolumeDescriptor>> {
    let file = match std::fs::File::open(path.join(VOLUME_DESCRIPTOR_NAME)) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_VOLUME_DESCRIPTOR_BYTES + 1)
        .read_to_end(&mut bytes)?;
    VolumeDescriptor::parse(&bytes).map(Some)
}

fn create_volume_descriptor(
    path: &Path,
    descriptor: &VolumeDescriptor,
) -> Result<VolumeDescriptor> {
    let mut temporary = tempfile::NamedTempFile::new_in(path)?;
    temporary.write_all(&descriptor.to_bytes()?)?;
    temporary.as_file().sync_all()?;
    match temporary.persist_noclobber(path.join(VOLUME_DESCRIPTOR_NAME)) {
        Ok(_) => cipherfs::core::storage::sync_directory(path)?,
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.error.into()),
    }
    read_volume_descriptor(path)?
        .ok_or_else(|| Error::Corrupted("Volume descriptor disappeared".into()))
}

fn replace_volume_descriptor(path: &Path, descriptor: &VolumeDescriptor) -> Result<()> {
    let mut staged = tempfile::NamedTempFile::new_in(path)?;
    staged.write_all(&descriptor.to_bytes()?)?;
    staged.as_file().sync_all()?;
    staged
        .persist(path.join(VOLUME_DESCRIPTOR_NAME))
        .map_err(|error| error.error)?;
    Ok(cipherfs::core::storage::sync_directory(path)?)
}

fn timestamp_ms() -> Result<u64> {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::InvalidConfig("System clock is before Unix epoch".into()))?;
    u64::try_from(time.as_millis())
        .map_err(|_| Error::InvalidConfig("System clock is out of range".into()))
}

fn sync_error(error: impl std::fmt::Display) -> Error {
    Error::InvalidConfig(error.to_string())
}

/// One configured disk, including absent and detached disks.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VolumeStatus {
    /// Configured path of the volume root.
    pub path: std::path::PathBuf,
    /// Whether the volume has left the active topology.
    pub detached: bool,
    /// Whether the volume is available for use.
    pub online: bool,
    /// Descriptor observed on the volume, when readable.
    pub descriptor: Option<VolumeDescriptor>,
    /// Why the volume could not be used, if known.
    pub error: Option<String>,
}

/// Inspect all configured roots without creating files or requiring all disks.
pub fn volume_status(vault: &Vault, id: StoreId) -> Result<Vec<VolumeStatus>> {
    let config = vault
        .stores()?
        .into_iter()
        .find(|store| store.id == id)
        .ok_or_else(|| Error::InvalidConfig("Store is not configured".into()))?;
    let StoreLocation::Volumes { volumes, .. } = config.location else {
        return Err(Error::InvalidConfig("Store is not a volume group".into()));
    };
    Ok(volumes
        .into_iter()
        .map(|volume| {
            let online = volume.path.is_dir();
            let (descriptor, error) = match read_volume_descriptor(&volume.path) {
                Ok(Some(descriptor))
                    if descriptor.store_id == id
                        && vault.vault_id().ok() == Some(descriptor.vault_id) =>
                {
                    (Some(descriptor), None)
                }
                Ok(Some(_)) => (
                    None,
                    Some("Volume belongs to a different store or vault".into()),
                ),
                Ok(None) => (None, Some("Volume descriptor is absent".into())),
                Err(error) => (None, Some(error.to_string())),
            };
            VolumeStatus {
                path: volume.path,
                detached: volume.detached,
                online,
                descriptor,
                error,
            }
        })
        .collect())
}

/// Convert without moving, rewriting or deleting existing directory objects.
/// The descriptor is durable before the atomic local configuration replacement;
/// retrying an interrupted conversion reuses its original volume identity.
pub fn convert_directory_store(vault: &Vault, id: StoreId) -> Result<VolumeDescriptor> {
    let mut config = vault
        .stores()?
        .into_iter()
        .find(|store| store.id == id)
        .ok_or_else(|| Error::InvalidConfig("Store is not configured".into()))?;
    let path = match &config.location {
        StoreLocation::Directory {
            path,
            cloud_folder: false,
        } => path.clone(),
        StoreLocation::Volumes { volumes, copies: 1 } if volumes.len() == 1 => {
            volumes[0].path.clone()
        }
        _ => {
            return Err(Error::InvalidConfig(
                "Conversion requires a single non-cloud directory store".into(),
            ));
        }
    };
    crate::sync::stores::validate_store_location(&vault.info().path, &config.location)
        .map_err(sync_error)?;
    let directory =
        DirectoryObjectStore::open(&path, ObjectStoreLimits::default()).map_err(sync_error)?;
    require_local_volume(&directory).map_err(sync_error)?;
    let bytes = directory
        .read_descriptor()
        .map_err(sync_error)?
        .ok_or_else(|| {
            Error::InvalidConfig("Conversion requires an initialized directory store".into())
        })?;
    let store_descriptor = cipherfs::core::format::StoreDescriptor::parse(&bytes)?;
    if store_descriptor.vault_id != vault.vault_id()?
        || store_descriptor.name_encoding != config.name_encoding
        || directory
            .list("s/", None, 2)
            .map_err(sync_error)?
            .entries
            .iter()
            .map(|entry| &entry.name)
            .collect::<Vec<_>>()
            != vec![&ObjectName::Store(id).to_string()]
    {
        return Err(Error::InvalidConfig(
            "Directory store identity mismatch".into(),
        ));
    }
    let actual = VaultSyncEngine::new(vault, &directory)
        .store_id()
        .map_err(sync_error)?;
    if actual != id {
        return Err(Error::InvalidConfig(
            "Directory store identity mismatch".into(),
        ));
    }
    let volume_id = VolumeId::random();
    let descriptor = create_volume_descriptor(
        &path,
        &VolumeDescriptor::new(
            vault.vault_id()?,
            id,
            volume_id,
            vec![VolumeMember {
                volume_id,
                detached: false,
            }],
            1,
            timestamp_ms()?,
        ),
    )?;
    if descriptor.vault_id != vault.vault_id()?
        || descriptor.store_id != id
        || descriptor.copies != 1
        || descriptor.volumes.len() != 1
        || descriptor.volumes[0].detached
    {
        return Err(Error::InvalidConfig(
            "Existing volume descriptor does not match conversion".into(),
        ));
    }
    config.location = StoreLocation::Volumes {
        volumes: vec![VolumeConfig::new(path)],
        copies: 1,
    };
    vault.add_store(config)?;
    Ok(descriptor)
}

fn require_local_volume(directory: &DirectoryObjectStore) -> ObjectStoreResult<()> {
    if directory.requires_upload_confirmation() {
        return Err(ObjectStoreError::Unsupported(
            "Volume groups require local disks; cloud-folder confirmation is not supported",
        ));
    }
    Ok(())
}

/// Register a new group. Every root must be empty of store objects; an existing
/// single directory is converted explicitly instead.
pub fn add_volume_store(
    vault: &Vault,
    volumes: Vec<VolumeConfig>,
    copies: u8,
    name_encoding: cipherfs::core::ObjectNameEncoding,
) -> Result<StoreConfig> {
    add_volume_store_with_layout(vault, volumes, copies, name_encoding, None)
}

/// Register a new group with an explicitly requested store path layout.
pub fn add_volume_store_with_layout(
    vault: &Vault,
    volumes: Vec<VolumeConfig>,
    copies: u8,
    name_encoding: cipherfs::core::ObjectNameEncoding,
    creation_layout: Option<StoreLayout>,
) -> Result<StoreConfig> {
    let location = StoreLocation::Volumes { volumes, copies };
    crate::sync::stores::validate_store_location(&vault.info().path, &location)
        .map_err(sync_error)?;
    let StoreLocation::Volumes { volumes, .. } = &location else {
        unreachable!()
    };
    let mut existing = Vec::new();
    for volume in volumes {
        if volume.detached {
            return Err(Error::InvalidConfig("New volumes must be attached".into()));
        }
        let directory = DirectoryObjectStore::open(&volume.path, ObjectStoreLimits::default())
            .map_err(sync_error)?;
        require_local_volume(&directory).map_err(sync_error)?;
        let saved = read_volume_descriptor(&volume.path)?;
        if saved.is_none()
            && (directory.read_descriptor().map_err(sync_error)?.is_some()
                || !directory
                    .list("", None, 1)
                    .map_err(sync_error)?
                    .entries
                    .is_empty())
        {
            return Err(Error::InvalidConfig(
                "New volume roots must not contain existing store objects; use convert".into(),
            ));
        }
        if let Some(saved) = &saved {
            if let Some(bytes) = directory.read_descriptor().map_err(sync_error)? {
                let descriptor = cipherfs::core::format::StoreDescriptor::parse(&bytes)?;
                if descriptor.vault_id != saved.vault_id
                    || descriptor.name_encoding != name_encoding
                {
                    return Err(Error::InvalidConfig(
                        "Volume store descriptor mismatch".into(),
                    ));
                }
            }
            let expected = ObjectName::Store(saved.store_id).to_string();
            if directory
                .list("s/", None, 2)
                .map_err(sync_error)?
                .entries
                .iter()
                .any(|entry| entry.name != expected)
            {
                return Err(Error::InvalidConfig("Volume store marker mismatch".into()));
            }
        }
        existing.push(saved);
    }
    let saved = existing.iter().flatten().next();
    let id = saved.map_or_else(StoreId::random, |descriptor| descriptor.store_id);
    let members = if let Some(saved) = saved {
        if saved.vault_id != vault.vault_id()?
            || saved.copies != copies
            || saved.volumes.len() != volumes.len()
        {
            return Err(Error::InvalidConfig(
                "Interrupted volume registration has a different topology".into(),
            ));
        }
        saved.volumes.clone()
    } else {
        volumes
            .iter()
            .map(|_| VolumeMember {
                volume_id: VolumeId::random(),
                detached: false,
            })
            .collect()
    };
    let written_at_epoch_ms =
        saved.map_or_else(timestamp_ms, |saved| Ok(saved.written_at_epoch_ms))?;
    // Validate the entire preexisting topology before adding any missing files.
    for (position, actual) in existing.iter().enumerate() {
        if let Some(actual) = actual {
            if *actual
                != (VolumeDescriptor::new(
                    vault.vault_id()?,
                    id,
                    members[position].volume_id,
                    members.clone(),
                    copies,
                    written_at_epoch_ms,
                ))
            {
                return Err(Error::InvalidConfig("Volume descriptor mismatch".into()));
            }
        }
    }
    for (position, volume) in volumes.iter().enumerate() {
        let expected = VolumeDescriptor::new(
            vault.vault_id()?,
            id,
            members[position].volume_id,
            members.clone(),
            copies,
            written_at_epoch_ms,
        );
        if let Some(actual) = &existing[position] {
            if *actual != expected {
                return Err(Error::InvalidConfig("Volume descriptor mismatch".into()));
            }
        }
        let actual = create_volume_descriptor(&volume.path, &expected)?;
        if actual != expected {
            return Err(Error::InvalidConfig(
                "Volume descriptor changed during registration".into(),
            ));
        }
    }
    let config = StoreConfig {
        creation_layout,
        id,
        location,
        name_encoding,
        credential_ref: None,
    };
    // Initialize the store marker and the frozen store descriptor.
    let group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    group
        .create_descriptor(
            &cipherfs::core::format::StoreDescriptor::new(
                vault.vault_id()?,
                creation_layout.unwrap_or_default(),
            )
            .to_bytes(),
        )
        .map_err(sync_error)?;
    group
        .put(&ObjectName::Store(id), &mut std::io::empty())
        .map_err(sync_error)?;
    if VaultSyncEngine::new(vault, &group)
        .store_id()
        .map_err(sync_error)?
        != id
    {
        return Err(Error::InvalidConfig(
            "Volume group identity mismatch".into(),
        ));
    }
    vault.remember_volume_paths(id, &group.online_volume_paths().map_err(sync_error)?)?;
    vault.add_store(config.clone())?;
    Ok(config)
}

mod live;
pub(crate) use live::LiveVolumeStore;
mod maintenance;
pub(crate) mod metrics;
pub use metrics::{VolumePerformance, VolumePerformanceSnapshot, snapshot as performance_snapshot};
pub(in crate::core) mod placement;
#[doc(hidden)]
pub use placement::set_volume_capacity_for_testing;
mod publication;
mod reconcile;
pub(crate) mod topology;
pub use maintenance::{
    VolumeMaintenanceReport, add_volume, drain_volume, encode_volume_forget_intent_for_testing,
    forget_detached_volume, rebuild_volume_map, repair_volume_store, resume_forget_intent,
    set_volume_copies,
};

#[derive(Clone)]
struct OnlineVolume {
    config: VolumeConfig,
    volume_id: VolumeId,
    directory: DirectoryObjectStore,
}

fn is_checkpoint_object(name: &ObjectName) -> bool {
    matches!(
        name,
        ObjectName::Checkpoint { .. } | ObjectName::CheckpointData { .. }
    )
}

impl OnlineVolume {
    fn physical_path(&self, name: &ObjectName) -> ObjectStoreResult<std::path::PathBuf> {
        let path = self
            .directory
            .layout()?
            .path_of(&name.to_string())
            .ok_or(ObjectStoreError::Integrity)?;
        Ok(self.config.path.join(path))
    }
}

/// A logical store whose configured roots are revalidated before every operation.
#[derive(Clone)]
pub struct VolumeGroupStore {
    volumes: Vec<VolumeConfig>,
    descriptor: VolumeDescriptor,
    reservations: std::sync::Arc<std::sync::Mutex<placement::Reservations>>,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    provisional_topology: bool,
    online_cache: std::sync::Arc<std::sync::Mutex<Option<(std::time::Instant, Vec<OnlineVolume>)>>>,
    index_target_bytes: Option<u64>,
    layout_cache: std::sync::Arc<std::sync::Mutex<Option<StoreLayout>>>,
}

impl VolumeGroupStore {
    fn check_available(&self) -> ObjectStoreResult<()> {
        if self.is_closed() {
            Err(ObjectStoreError::Transport("Volume transport cancelled"))
        } else {
            Ok(())
        }
    }

    /// Open a configured volume group and validate its current topology.
    pub fn open(location: &StoreLocation) -> ObjectStoreResult<Self> {
        location
            .validate_volumes()
            .map_err(|_| ObjectStoreError::InvalidConfiguration("Invalid volume configuration"))?;
        let StoreLocation::Volumes { volumes, .. } = location else {
            return Err(ObjectStoreError::InvalidConfiguration(
                "Expected volume group",
            ));
        };
        let mut descriptors = Vec::new();
        for volume in volumes.iter().filter(|volume| !volume.detached) {
            if volume.path.is_dir() {
                if let Some(descriptor) =
                    read_volume_descriptor(&volume.path).map_err(|_| ObjectStoreError::Integrity)?
                {
                    require_local_volume(&DirectoryObjectStore::open(
                        &volume.path,
                        ObjectStoreLimits::default(),
                    )?)?;
                    descriptors.push(descriptor);
                }
            }
        }
        let descriptor = descriptors
            .into_iter()
            .max_by_key(|value| value.written_at_epoch_ms)
            .ok_or(ObjectStoreError::InvalidConfiguration("No online volumes"))?;
        let group = Self {
            volumes: volumes.clone(),
            descriptor,
            reservations: std::sync::Arc::default(),
            cancelled: std::sync::Arc::default(),
            provisional_topology: false,
            online_cache: std::sync::Arc::default(),
            index_target_bytes: None,
            layout_cache: std::sync::Arc::default(),
        };
        Ok(group)
    }

    /// Container target for tests, passed to every volume.
    pub fn with_index_container_target_bytes(mut self, bytes: u64) -> ObjectStoreResult<Self> {
        // Validate once with the same bounds a volume applies.
        DirectoryObjectStore::open(
            &self
                .volumes
                .iter()
                .find(|volume| !volume.detached && volume.path.is_dir())
                .ok_or(ObjectStoreError::InvalidConfiguration("No online volumes"))?
                .path,
            ObjectStoreLimits::default(),
        )?
        .with_index_container_target_bytes(bytes)?;
        self.index_target_bytes = Some(bytes);
        self.invalidate_online_cache();
        Ok(self)
    }

    pub(crate) fn invalidate_online_cache(&self) {
        if let Ok(mut guard) = self.online_cache.lock() {
            *guard = None;
        }
    }

    fn online_volumes(&self) -> ObjectStoreResult<Vec<OnlineVolume>> {
        if self.cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ObjectStoreError::Transport("Cancelled"));
        }
        const CACHE_TTL: std::time::Duration = std::time::Duration::from_millis(1000);
        if let Ok(guard) = self.online_cache.lock() {
            if let Some((instant, online)) = guard.as_ref() {
                if instant.elapsed() < CACHE_TTL
                    && online.iter().all(|v| {
                        v.config.path.is_dir()
                            && self
                                .volumes
                                .iter()
                                .any(|vol| !vol.detached && vol.path == v.config.path)
                    })
                {
                    let result: Vec<_> = online
                        .iter()
                        .map(|v| {
                            let mut v = v.clone();
                            v.directory = v.directory.with_cancellation(self.cancelled.clone());
                            v
                        })
                        .collect();
                    return Ok(result);
                }
            }
        }
        self.check_available()?;
        let mut online = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        for volume in self.volumes.iter().filter(|volume| !volume.detached) {
            self.check_available()?;
            // An unmounted disk may leave an existing empty mount-point directory.
            if !volume.path.is_dir() {
                continue;
            }
            let Some(other) =
                read_volume_descriptor(&volume.path).map_err(|_| ObjectStoreError::Integrity)?
            else {
                continue;
            };
            if other.store_id != self.descriptor.store_id
                || other.vault_id != self.descriptor.vault_id
            {
                return Err(ObjectStoreError::InvalidConfiguration(
                    "Inconsistent volume group identities",
                ));
            }
            if other.written_at_epoch_ms > self.descriptor.written_at_epoch_ms {
                return Err(ObjectStoreError::InvalidConfiguration(
                    "Volume topology changed; reopen the store",
                ));
            }
            if other.written_at_epoch_ms == self.descriptor.written_at_epoch_ms
                && (other.volumes != self.descriptor.volumes
                    || other.copies != self.descriptor.copies)
            {
                return Err(ObjectStoreError::InvalidConfiguration(
                    "Conflicting volume topology",
                ));
            }
            let Some(member) = self
                .descriptor
                .volumes
                .iter()
                .find(|member| member.volume_id == other.volume_id)
            else {
                return Err(ObjectStoreError::InvalidConfiguration(
                    "Unknown volume identity",
                ));
            };
            if member.detached {
                continue;
            }
            if !ids.insert(member.volume_id) {
                return Err(ObjectStoreError::InvalidConfiguration(
                    "Duplicate volume identity",
                ));
            }
            // Identity is checked before Directory can create its temporary directory.
            let directory = DirectoryObjectStore::open(&volume.path, ObjectStoreLimits::default())?
                .with_cancellation(self.cancelled.clone())
                .with_volume_metrics(
                    self.descriptor.vault_id,
                    self.descriptor.store_id,
                    other.volume_id,
                );
            let directory = match self.index_target_bytes {
                Some(bytes) => directory.with_index_container_target_bytes(bytes)?,
                None => directory,
            };
            require_local_volume(&directory)?;
            online.push(OnlineVolume {
                config: volume.clone(),
                volume_id: member.volume_id,
                directory,
            });
        }
        if let Ok(mut guard) = self.online_cache.lock() {
            *guard = Some((std::time::Instant::now(), online.clone()));
        }
        Ok(online)
    }
}

impl ObjectStore for VolumeGroupStore {
    fn layout(&self) -> ObjectStoreResult<StoreLayout> {
        if let Some(layout) = *self
            .layout_cache
            .lock()
            .map_err(|_| ObjectStoreError::Integrity)?
        {
            return Ok(layout);
        }
        let Some(bytes) = self.read_descriptor()? else {
            return Ok(StoreLayout::default());
        };
        let layout = cipherfs::core::format::StoreDescriptor::parse(&bytes)
            .map_err(|_| ObjectStoreError::Integrity)?
            .layout();
        *self
            .layout_cache
            .lock()
            .map_err(|_| ObjectStoreError::Integrity)? = Some(layout);
        Ok(layout)
    }
    fn scoped_transport(&self) -> Option<std::sync::Arc<dyn ObjectStore>> {
        let mut scoped = self.clone();
        scoped.cancelled = std::sync::Arc::default();
        Some(std::sync::Arc::new(scoped))
    }
    fn cancel_pending(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::Release);
    }
    fn is_closed(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::Acquire)
    }
    fn content_available(&self) -> bool {
        !self.is_closed()
    }
    fn volume_store_id(&self) -> Option<StoreId> {
        Some(self.descriptor.store_id)
    }
    fn volume_copies(&self) -> ObjectStoreResult<Option<u8>> {
        Ok(Some(self.descriptor.copies))
    }
    fn online_volume_ids(&self) -> ObjectStoreResult<Option<Vec<StoreId>>> {
        let mut ids: Vec<_> = self
            .online_volumes()?
            .into_iter()
            .map(|volume| volume.volume_id)
            .collect();
        ids.sort();
        self.reset_capacity_observation()?;
        Ok(Some(ids))
    }
    fn online_volume_paths(&self) -> ObjectStoreResult<Vec<(std::path::PathBuf, StoreId)>> {
        Ok(self
            .online_volumes()?
            .into_iter()
            .map(|volume| (volume.config.path, volume.volume_id))
            .collect())
    }
    fn reconcile_volume_metadata(&self) -> ObjectStoreResult<()> {
        self.reconcile_metadata()
    }
    fn refresh_volume_topology(&self) -> ObjectStoreResult<()> {
        self.invalidate_online_cache();
        Ok(())
    }
    fn prepare_file_placement(
        &self,
        file: cipherfs::core::FileId,
        units: &[([u8; 32], u32)],
        cached: Option<&cipherfs::core::RemotePackPlacement>,
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        self.prepare_placement(file, units, cached, locators)
            .map(Some)
    }
    fn find_complete_version_placement(
        &self,
        units: &[([u8; 32], u32)],
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        self.complete_version_placement(units, locators)
    }
    fn confirm_pack_placement(
        &self,
        name: &ObjectName,
        placement: &cipherfs::core::RemotePackPlacement,
    ) -> ObjectStoreResult<bool> {
        self.confirm_placement(name, placement)
    }
    fn put_prepared_pack(
        &self,
        prepared: &cipherfs::core::PreparedRemotePack,
        placement: Option<&cipherfs::core::RemotePackPlacement>,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<PutResult> {
        match placement {
            Some(placement) => self.put_placed_pack(prepared, placement, payload),
            None => self.put(&prepared.locator.pack, payload),
        }
    }

    fn limits(&self) -> ObjectStoreLimits {
        ObjectStoreLimits::default()
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        let online = self.online_volumes()?;
        if online.len() < usize::from(self.descriptor.copies) {
            return Err(ObjectStoreError::InvalidConfiguration(
                "Fewer online volumes than required copies",
            ));
        }
        if matches!(name, ObjectName::Pack { .. }) && self.descriptor.volumes.len() > 1 {
            return Err(ObjectStoreError::Unsupported(
                "Whole-file placement is required for multi-volume content",
            ));
        }
        let mut staged = tempfile::NamedTempFile::new()?;
        let length = std::io::copy(
            &mut payload.take(self.limits().max_object_size_bytes + 1),
            staged.as_file_mut(),
        )?;
        if length > self.limits().max_object_size_bytes {
            return Err(ObjectStoreError::ObjectTooLarge {
                max_object_size_bytes: self.limits().max_object_size_bytes,
            });
        }
        let online = self.online_volumes()?;
        let copies = usize::from(self.descriptor.copies);
        let targets = if is_checkpoint_object(name) && online.len() > copies {
            use std::cmp::Reverse;
            let mut ranked = online
                .into_iter()
                .map(|volume| {
                    let present = volume.physical_path(name)?.try_exists()?;
                    let free = placement::free_bytes(&volume)?;
                    Ok((Reverse(present), Reverse(free), volume.volume_id, volume))
                })
                .collect::<ObjectStoreResult<Vec<_>>>()?;
            // Keep replicas from an earlier attempt even if free space changed.
            ranked.sort_by_key(|(present, free, id, _)| (*present, *free, *id));
            ranked.truncate(copies);
            ranked.into_iter().map(|(_, _, _, volume)| volume).collect()
        } else {
            online
        };
        if targets.len() < copies {
            return Err(ObjectStoreError::InvalidConfiguration(
                "Fewer online volumes than required copies",
            ));
        }
        publication::publish(&targets, |volume| {
            self.check_available()?;
            // Reopen creates an independent cursor; File::try_clone shares its
            // seek position and cannot safely feed concurrent publications.
            let mut payload = staged.reopen()?;
            self.capacity_write(volume, length, || volume.directory.put(name, &mut payload))
        })
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        for volume in self.online_volumes()? {
            let directory = &volume.directory;
            if let found @ Fetch::Found(_) = directory.get(name)? {
                return Ok(found);
            }
        }
        Ok(Fetch::NotArrived)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        // Stage each probe so an incomplete replica cannot prefix the next one.
        for volume in self.online_volumes()? {
            let directory = &volume.directory;
            let mut staged = tempfile::tempfile()?;
            if directory.get_to_writer(name, &mut staged)? {
                use std::io::{Seek, SeekFrom};
                staged.seek(SeekFrom::Start(0))?;
                std::io::copy(&mut staged, output)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn get_range(
        &self,
        name: &ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        for volume in self.online_volumes()? {
            let directory = &volume.directory;
            if let found @ Fetch::Found(_) =
                directory.get_range(name, offset_bytes, length_bytes)?
            {
                return Ok(found);
            }
        }
        Ok(Fetch::NotArrived)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        crate::sync::object_store::validate_page_size(page_size)?;
        let mut entries = BTreeMap::new();
        let mut more = false;
        for volume in self.online_volumes()? {
            let directory = &volume.directory;
            let page = directory.list(prefix, after, page_size)?;
            more |= page.next_after.is_some();
            for entry in page.entries {
                entries.insert(entry.name.clone(), entry);
            }
        }
        more |= entries.len() > page_size;
        let entries: Vec<_> = entries.into_values().take(page_size).collect();
        let next_after = if more {
            entries.last().map(|entry| entry.name.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            entries,
            next_after,
        })
    }
    fn confirms_absent(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        let attached = self
            .descriptor
            .volumes
            .iter()
            .filter(|volume| !volume.detached)
            .count();
        // A disk unmounted before or during the probe looks empty.
        self.invalidate_online_cache();
        let online = self.online_volumes()?;
        for volume in &online {
            if !volume.directory.confirms_absent(name)? {
                return Ok(false);
            }
        }
        self.invalidate_online_cache();
        Ok(attached != 0 && online.len() == attached && self.online_volumes()?.len() == attached)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.invalidate_online_cache();
        let online = self.online_volumes()?;
        let attached = self
            .descriptor
            .volumes
            .iter()
            .filter(|volume| !volume.detached)
            .count();
        if online.len() != attached || online.is_empty() {
            return Err(ObjectStoreError::Transport(
                "Volume deletion requires every attached member",
            ));
        }
        for volume in online {
            volume.directory.delete(name)?;
        }
        Ok(())
    }
    fn supports_range(&self) -> bool {
        true
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        let mut result = None;
        let mut validated = None;
        for volume in self.online_volumes()? {
            let directory = &volume.directory;
            if let Some(bytes) = directory.read_descriptor()? {
                let descriptor = cipherfs::core::format::StoreDescriptor::parse(&bytes)
                    .map_err(|_| ObjectStoreError::Integrity)?;
                if validated.is_some_and(|previous| previous != descriptor) {
                    return Err(ObjectStoreError::Integrity);
                }
                validated = Some(descriptor);
                if result.is_none() {
                    result = Some(bytes);
                }
            }
        }
        Ok(result)
    }
    fn index_appendable(&self) -> bool {
        self.online_volumes().is_ok_and(|online| {
            !online.is_empty()
                && online
                    .iter()
                    .all(|volume| volume.directory.index_appendable())
        })
    }
    fn index_container_target_bytes(&self) -> u64 {
        self.index_target_bytes
            .unwrap_or(if self.index_appendable() {
                8 * 1024 * 1024
            } else {
                crate::sync::object_store::DEFAULT_INDEX_CONTAINER_TARGET_BYTES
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
        self.check_available()?;
        let online = self.online_volumes()?;
        if online.is_empty() || !online.iter().all(|v| v.directory.index_appendable()) {
            return Err(ObjectStoreError::Unsupported("index tail append"));
        }
        let mut merged: Option<IndexAppendReport> = None;
        for volume in &online {
            self.check_available()?;
            let report = volume.directory.append_index_after_checkpoint(
                device,
                through_seq,
                return_start,
                compacted_through,
                segment,
            )?;
            merged = Some(match merged {
                None => report,
                Some(mut total) => {
                    total.stored_through_seq =
                        total.stored_through_seq.min(report.stored_through_seq);
                    total.appended_segments_count = total
                        .appended_segments_count
                        .max(report.appended_segments_count);
                    total.appended_bytes = total.appended_bytes.max(report.appended_bytes);
                    for name in report.sealed {
                        if !total.sealed.contains(&name) {
                            total.sealed.push(name);
                        }
                    }
                    total.tail = match (total.tail, report.tail) {
                        (Some(a), Some(b)) => Some(
                            if (b.first_seq, b.size_bytes) > (a.first_seq, a.size_bytes) {
                                b
                            } else {
                                a
                            },
                        ),
                        (a, b) => a.or(b),
                    };
                    total
                }
            });
        }
        merged.ok_or(ObjectStoreError::InvalidConfiguration("No online volumes"))
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<IndexTail>> {
        let mut merged: BTreeMap<(cipherfs::core::index::DeviceId, u64), IndexTail> =
            BTreeMap::new();
        for volume in self.online_volumes()? {
            for tail in volume.directory.list_index_tails()? {
                let slot = merged
                    .entry((tail.device, tail.first_seq))
                    .or_insert_with(|| tail.clone());
                if tail.size_bytes > slot.size_bytes {
                    *slot = tail;
                }
            }
        }
        Ok(merged.into_values().collect())
    }
    fn read_index_tail(&self, tail: &IndexTail) -> ObjectStoreResult<Fetch> {
        let mut longest: Option<Vec<u8>> = None;
        for volume in self.online_volumes()? {
            if let Fetch::Found(bytes) = volume.directory.read_index_tail(tail)? {
                if longest
                    .as_ref()
                    .is_none_or(|current| bytes.len() > current.len())
                {
                    longest = Some(bytes);
                }
            }
        }
        Ok(longest.map_or(Fetch::NotArrived, Fetch::Found))
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        let layout = cipherfs::core::format::StoreDescriptor::parse(bytes)
            .map_err(|_| ObjectStoreError::Integrity)?
            .layout();
        let mut result = PutResult::AlreadyPresent;
        for volume in self.online_volumes()? {
            let directory = &volume.directory;
            if self.capacity_write(&volume, bytes.len() as u64, || {
                directory.create_descriptor(bytes)
            })? != PutResult::AlreadyPresent
            {
                result = PutResult::Created;
            }
        }
        if result == PutResult::Created {
            *self
                .layout_cache
                .lock()
                .map_err(|_| ObjectStoreError::Integrity)? = Some(layout);
        }
        Ok(result)
    }
}
