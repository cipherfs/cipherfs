//! Durable objects and range reads in the common Directory layout.

use super::super::{Error, Result};
use crate::core::{
    ObjectName, StoreId,
    format::store_descriptor::{
        MAX_STORE_DESCRIPTOR_BYTES, STORE_DESCRIPTOR_NAME, StoreDescriptor,
    },
    index::{SegmentRef, VaultId, container, store_layout::StoreLayout},
    owner::private::PrivateDirectory,
    storage::volume_descriptor::{
        MAX_VOLUME_DESCRIPTOR_BYTES, VOLUME_DESCRIPTOR_NAME, VolumeDescriptor,
    },
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

pub(super) struct Volume {
    root: PrivateDirectory,
    layout: StoreLayout,
    pub(super) descriptor: VolumeDescriptor,
}

fn optional<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn descriptor(dir: &PrivateDirectory, name: &str, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    let Some(file) = optional(dir.open_file(name, false))? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

fn publish(
    directory: &PrivateDirectory,
    name: &str,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<bool> {
    if optional(directory.open_file(name, false))?.is_some() {
        return Ok(false);
    }
    let mut pending = tempfile::NamedTempFile::new_in(directory.path())?;
    write(pending.as_file_mut())?;
    pending.as_file().sync_all()?;
    match pending.persist_noclobber(directory.path().join(name)) {
        Ok(_) => {
            directory.sync()?;
            Ok(true)
        }
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error.error.into()),
    }
}

impl Volume {
    pub(super) fn update_descriptor(&self, descriptor: &VolumeDescriptor) -> Result<()> {
        let mut staged = tempfile::NamedTempFile::new_in(self.root.path())?;
        staged.write_all(&descriptor.to_bytes()?)?;
        staged.as_file().sync_all()?;
        staged
            .persist(self.root.path().join(VOLUME_DESCRIPTOR_NAME))
            .map_err(|error| error.error)?;
        self.root.sync()
    }

    pub(super) fn repair_ranges(&self, name: ObjectName, units: &[(u64, Vec<u8>)]) -> Result<()> {
        let write = |file: &mut File| -> Result<()> {
            for (offset, bytes) in units {
                file.seek(SeekFrom::Start(*offset))?;
                file.write_all(bytes)?;
            }
            Ok(())
        };
        if let Some(mut file) = self.pack(name)? {
            write(&mut file)?;
            file.sync_all()?;
        } else {
            self.put_with(name, |file| {
                file.set_len(name.pack_id().ok_or(Error::Aborted)?.length_bytes())?;
                write(file)
            })?;
        }
        Ok(())
    }

    pub(super) fn path(&self) -> &Path {
        self.root.path()
    }

    pub(super) fn archived_original(&self, reference: SegmentRef) -> Result<Option<Vec<u8>>> {
        let prefix = ObjectName::segment_position_prefix(&reference.device, reference.seq);
        let relative = self.layout.path_prefix_of(&prefix);
        let Some((parent, basename_prefix)) = relative.rsplit_once('/') else {
            return Err(Error::Aborted);
        };
        let mut directory = PrivateDirectory::vault(self.root.path())?;
        for component in parent.split('/') {
            let Some(child) = optional(directory.child(component, false))? else {
                return Ok(None);
            };
            directory = child;
        }
        for entry in std::fs::read_dir(directory.path())? {
            let filename = entry?.file_name();
            let Some(filename) = filename
                .to_str()
                .filter(|name| name.starts_with(basename_prefix))
            else {
                continue;
            };
            let path = format!("{parent}/{filename}");
            let Some(name) = self
                .layout
                .name_of(&path)
                .and_then(|name| ObjectName::parse(&name))
            else {
                continue;
            };
            if !matches!(name, ObjectName::SegmentContainer { device, first, last, .. }
                if device == reference.device && first == reference.seq && last == reference.seq)
            {
                continue;
            }
            let Some(file) = optional(directory.open_file(filename, false))? else {
                continue;
            };
            let mut bytes = Vec::new();
            file.take(container::CONTAINER_MAX_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            if let Some(original) = container::archived_original(name, &bytes, reference)? {
                return Ok(Some(original));
            }
        }
        Ok(None)
    }

    pub(super) fn read_descriptor(path: &Path) -> Result<Option<VolumeDescriptor>> {
        let Some(root) = optional(PrivateDirectory::vault(path))? else {
            return Ok(None);
        };
        descriptor(&root, VOLUME_DESCRIPTOR_NAME, MAX_VOLUME_DESCRIPTOR_BYTES)?
            .map(|bytes| VolumeDescriptor::parse(&bytes))
            .transpose()
    }

    pub(super) fn initialize(path: &Path, expected: &VolumeDescriptor) -> Result<Self> {
        let root = PrivateDirectory::vault(path)?;
        let store = StoreDescriptor::new(expected.vault_id, StoreLayout::default());
        publish(&root, STORE_DESCRIPTOR_NAME, |file| {
            file.write_all(&store.to_bytes())?;
            Ok(())
        })?;
        publish(&root, VOLUME_DESCRIPTOR_NAME, |file| {
            file.write_all(&expected.to_bytes()?)?;
            Ok(())
        })?;
        let volume = Self::open(path, expected.vault_id, expected.store_id)?
            .ok_or_else(|| Error::Corrupted("Full storage descriptor disappeared".into()))?;
        if &volume.descriptor != expected {
            return Err(Error::InvalidConfig(
                "Full storage volume identity differs".into(),
            ));
        }
        volume.put(ObjectName::Store(expected.store_id), &[])?;
        Ok(volume)
    }

    pub(super) fn open(path: &Path, vault: VaultId, store: StoreId) -> Result<Option<Self>> {
        let Some(root) = optional(PrivateDirectory::vault(path))? else {
            return Ok(None);
        };
        let Some(bytes) = descriptor(&root, VOLUME_DESCRIPTOR_NAME, MAX_VOLUME_DESCRIPTOR_BYTES)?
        else {
            return Ok(None);
        };
        let volume = VolumeDescriptor::parse(&bytes)?;
        let bytes = descriptor(
            &root,
            STORE_DESCRIPTOR_NAME,
            MAX_STORE_DESCRIPTOR_BYTES as u64,
        )?
        .ok_or_else(|| Error::Corrupted("Full storage has no store descriptor".into()))?;
        let desc = StoreDescriptor::parse(&bytes)?;
        if volume.vault_id != vault || volume.store_id != store || desc.vault_id != vault {
            return Err(Error::InvalidConfig(
                "Full storage belongs to another vault or storage group".into(),
            ));
        }
        Ok(Some(Self {
            root,
            layout: desc.layout(),
            descriptor: volume,
        }))
    }

    fn parent(&self, name: ObjectName, create: bool) -> Result<Option<(PrivateDirectory, String)>> {
        object_parent(&self.root, &self.layout, name, create)
    }

    pub(super) fn put(&self, name: ObjectName, payload: &[u8]) -> Result<bool> {
        if !name.matches_payload(payload) {
            return Err(Error::Corrupted("Full storage object hash differs".into()));
        }
        let created = self.put_with(name, |file| {
            file.write_all(payload)?;
            Ok(())
        })?;
        if !created {
            let (directory, basename) = self.parent(name, false)?.ok_or(Error::Aborted)?;
            let file = directory.open_file(&basename, false)?;
            let mut bytes = Vec::new();
            file.take(payload.len() as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes != payload {
                return Err(Error::Corrupted(
                    "An existing full storage object differs".into(),
                ));
            }
        }
        Ok(created)
    }

    /// Publish supplied bytes durably. The caller verifies transferred pack bytes
    /// or writes a sparse file whose extents each match their locator.
    pub(super) fn put_with(
        &self,
        name: ObjectName,
        write: impl FnOnce(&mut File) -> Result<()>,
    ) -> Result<bool> {
        let (parent, name) = self.parent(name, true)?.ok_or(Error::Aborted)?;
        publish(&parent, &name, write)
    }

    pub(super) fn pack(&self, name: ObjectName) -> Result<Option<File>> {
        let Some((parent, basename)) = self.parent(name, false)? else {
            return Ok(None);
        };
        let Some(file) = optional(parent.open_file(&basename, false))? else {
            return Ok(None);
        };
        let identity = name.pack_id().ok_or(Error::Aborted)?;
        if file.metadata()?.len() != identity.length_bytes() {
            return Err(Error::Corrupted("Full storage pack length differs".into()));
        }
        Ok(Some(file))
    }

    pub(super) fn release_range(
        &self,
        name: ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
        keep_pack: bool,
    ) -> Result<u64> {
        use crate::core::storage::durability::{allocated_bytes, punch_unit_range};
        let Some((directory, basename)) = self.parent(name, false)? else {
            return Ok(0);
        };
        let Some(file) = optional(directory.open_file(&basename, false))? else {
            return Ok(0);
        };
        let path = directory.path().join(&basename);
        let before = allocated_bytes(&path)?;
        if !keep_pack {
            drop(file);
            directory.remove(&basename)?;
            directory.sync()?;
            return Ok(before);
        }
        punch_unit_range(&file, offset_bytes, length_bytes)?;
        Ok(before.saturating_sub(allocated_bytes(&path)?))
    }

    pub(super) fn read_unit(
        &self,
        name: ObjectName,
        hash: &[u8; 32],
        offset_bytes: u64,
        length_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        let Some(mut file) = self.pack(name)? else {
            return Ok(None);
        };
        read_verified_range(&mut file, hash, offset_bytes, length_bytes)
    }
}

pub(in crate::core::vault) fn object_parent(
    root: &PrivateDirectory,
    layout: &StoreLayout,
    name: ObjectName,
    create: bool,
) -> Result<Option<(PrivateDirectory, String)>> {
    let name = layout.path_of(&name.to_string()).ok_or(Error::Aborted)?;
    let (parent, basename) = name.rsplit_once('/').ok_or(Error::Aborted)?;
    let mut directory = PrivateDirectory::vault(root.path())?;
    for component in parent.split('/') {
        let child = match optional(directory.child(component, false))? {
            Some(child) => child,
            None if create => {
                let child = directory.child(component, true)?;
                directory.sync()?;
                child
            }
            None => return Ok(None),
        };
        directory = child;
    }
    Ok(Some((directory, basename.to_owned())))
}

/// One unit's range of a held pack. A unit is named by its plaintext, so its
/// bytes are checked when the unit is opened.
pub(in crate::core::vault) fn read_verified_range(
    file: &mut File,
    _hash: &[u8; 32],
    offset_bytes: u64,
    length_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    let length_bytes_in_file = file.metadata()?.len();
    if offset_bytes
        .checked_add(length_bytes)
        .is_none_or(|end| end > length_bytes_in_file)
    {
        return Err(Error::Corrupted("Unit locator exceeds its pack".into()));
    }
    let mut bytes = vec![0; usize::try_from(length_bytes).map_err(|_| Error::Aborted)?];
    file.seek(SeekFrom::Start(offset_bytes))?;
    file.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}
