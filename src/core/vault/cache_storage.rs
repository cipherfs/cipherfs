//! Sparse pack ranges and device-local cache metadata.

use super::{
    Error, Result, Vault,
    full_storage::volume::{object_parent, read_verified_range},
};
use crate::core::{
    DeviceId, ObjectName, StoreId,
    index::{PackLocator, VaultId, store_layout::StoreLayout},
    owner::private::PrivateDirectory,
    storage::{
        CacheEviction, RedbFileBuilder,
        durability::allocated_bytes,
        metadata_store::{LocationRule, Table, TxRead, UnitLocation, unit_locations_in},
    },
    wire::metadata_generated::{LocalCacheVolumes, LocalCachedPack, LocalCachedRange},
};
use prost::Message;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::File,
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::{Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};

const CONFIG_KEY: &[u8] = b"cache-volumes/v1";
const DESCRIPTOR_NAME: &str = "cipherfs-cache.json";
const PACKS: TableDefinition<&str, &[u8]> = TableDefinition::new("cache_packs");
const VOLUMES: TableDefinition<&[u8], u64> = TableDefinition::new("cache_volume_bytes");
const ACCESS: TableDefinition<u8, u64> = TableDefinition::new("cache_access");

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    format: String,
    version: u32,
    vault_id: VaultId,
    device_id: DeviceId,
    volume_id: StoreId,
}

#[cfg(test)]
pub(in crate::core) fn descriptor_format_vector() -> Result<String> {
    serde_json::to_string(&Descriptor {
        format: "cipherfs-cache".into(),
        version: 1,
        vault_id: VaultId([0; 16]),
        device_id: DeviceId([0; 32]),
        volume_id: StoreId([0; 16]),
    })
    .map(|mut json| {
        json.push('\n');
        json
    })
    .map_err(|error| Error::Corrupted(error.to_string()))
}

struct Volume {
    directory: PrivateDirectory,
    id: StoreId,
}

fn optional<T>(value: Result<T>) -> Result<Option<T>> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn database_error(error: impl std::fmt::Display) -> Error {
    Error::database(error.to_string())
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

impl Volume {
    fn open(
        directory: PrivateDirectory,
        vault_id: VaultId,
        device_id: DeviceId,
        create: bool,
    ) -> Result<Option<Self>> {
        let descriptor = match optional(directory.open_file(DESCRIPTOR_NAME, false))? {
            Some(file) => {
                let mut bytes = Vec::new();
                file.take(65_537).read_to_end(&mut bytes)?;
                if bytes.len() > 65_536 {
                    return Err(Error::Corrupted(
                        "Cache descriptor exceeds its size limit".into(),
                    ));
                }
                serde_json::from_slice::<Descriptor>(&bytes)
                    .map_err(|error| Error::Corrupted(error.to_string()))?
            }
            None if create => {
                if std::fs::read_dir(directory.path())?.next().is_some() {
                    return Err(Error::InvalidConfig("Cache volume must be empty".into()));
                }
                let descriptor = Descriptor {
                    format: "cipherfs-cache".into(),
                    version: 1,
                    vault_id,
                    device_id,
                    volume_id: StoreId::random(),
                };
                let mut temporary = tempfile::NamedTempFile::new_in(directory.path())?;
                serde_json::to_writer(&mut temporary, &descriptor)
                    .map_err(|error| Error::Corrupted(error.to_string()))?;
                temporary.write_all(b"\n")?;
                temporary.as_file().sync_all()?;
                temporary
                    .persist_noclobber(directory.path().join(DESCRIPTOR_NAME))
                    .map_err(|error| error.error)?;
                directory.sync()?;
                descriptor
            }
            None => return Ok(None),
        };
        if descriptor.format != "cipherfs-cache" || descriptor.version != 1 {
            return Err(Error::InvalidConfig("Unsupported cache descriptor".into()));
        }
        if (descriptor.vault_id, descriptor.device_id) != (vault_id, device_id) {
            return Err(Error::InvalidConfig(
                "Cache volume belongs to another device".into(),
            ));
        }
        Ok(Some(Self {
            directory,
            id: descriptor.volume_id,
        }))
    }

    fn pack(
        &self,
        name: ObjectName,
        create: bool,
    ) -> Result<Option<(PrivateDirectory, String, File)>> {
        let Some((directory, path)) =
            object_parent(&self.directory, &StoreLayout::default(), name, create)?
        else {
            return Ok(None);
        };
        Ok(optional(directory.open_file(&path, create))?.map(|file| (directory, path, file)))
    }
}

fn paths(tx: &impl TxRead) -> Result<Option<Vec<PathBuf>>> {
    tx.get_sealed::<Vec<u8>>(Table::Settings, CONFIG_KEY)?
        .map(|bytes| {
            let config = LocalCacheVolumes::decode(bytes.as_slice())
                .map_err(|error| Error::Corrupted(error.to_string()))?;
            Ok(config.paths.iter().map(PathBuf::from).collect())
        })
        .transpose()
}

pub(super) struct CacheStorage {
    index: Mutex<Option<Database>>,
    owner: DeviceId,
}

impl CacheStorage {
    pub(super) fn new(owner: DeviceId) -> Self {
        Self {
            index: Mutex::new(None),
            owner,
        }
    }

    // Keep the rebuildable index separate from authoritative MVCC writes.
    // Cache reads can occur while the caller already owns the latter.
    fn index(
        &self,
        root: &PrivateDirectory,
        create: bool,
    ) -> Result<MutexGuard<'_, Option<Database>>> {
        let mut index = self
            .index
            .lock()
            .map_err(|_| Error::Locked("Cache index lock poisoned".into()))?;
        if index.is_none()
            && let Some(file) = optional(root.open_file("cache-index.redb", create))?
        {
            let db = Database::builder()
                .create_on_file(file)
                .map_err(database_error)?;
            if create {
                let tx = db.begin_write().map_err(database_error)?;
                tx.open_table(PACKS).map_err(database_error)?;
                tx.open_table(VOLUMES).map_err(database_error)?;
                tx.open_table(ACCESS).map_err(database_error)?;
                tx.commit().map_err(database_error)?;
                root.sync()?;
            }
            *index = Some(db);
        }
        Ok(index)
    }

    fn volumes(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        create: bool,
    ) -> Result<Vec<Volume>> {
        let vault_id = tx.identity()?.vault_id;
        let mut volumes = Vec::new();
        if let Some(paths) = paths(tx)? {
            for path in paths {
                if let Some(directory) = optional(PrivateDirectory::vault(&path))?
                    && let Some(volume) = Volume::open(directory, vault_id, self.owner, false)?
                {
                    volumes.push(volume);
                }
            }
        } else if let Some(directory) = optional(root.child("cache", create))?
            && let Some(volume) = Volume::open(directory, vault_id, self.owner, create)?
        {
            if create {
                root.sync()?;
            }
            volumes.push(volume);
        }
        Ok(volumes)
    }

    fn row(db: &Database, name: &str) -> Result<Option<LocalCachedPack>> {
        let tx = db.begin_read().map_err(database_error)?;
        let rows = tx.open_table(PACKS).map_err(database_error)?;
        rows.get(name)
            .map_err(database_error)?
            .map(|value| LocalCachedPack::decode(value.value()).map_err(database_error))
            .transpose()
    }

    pub(super) fn read_unit(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        hash: &[u8; 32],
        record_access: bool,
        rule: LocationRule,
        check: &mut crate::core::storage::UnitCheck<'_>,
    ) -> Result<Option<(crate::core::storage::StatedEncryption, Vec<u8>)>> {
        let index = self.index(root, false)?;
        let Some(db) = index.as_ref() else {
            return Ok(None);
        };
        let volumes = self.volumes(root, tx, false)?;
        for location in unit_locations_in(tx, hash, rule)? {
            let name = location.pack.to_string();
            let Some(row) = Self::row(db, &name)? else {
                continue;
            };
            if !row
                .ranges
                .iter()
                .any(|range| matches_range(range, hash, location))
            {
                continue;
            }
            let Some(volume) = volumes
                .iter()
                .find(|volume| volume.id.0.as_slice() == row.volume_id)
            else {
                continue;
            };
            let Some((_, _, mut file)) = volume.pack(location.pack, false)? else {
                continue;
            };
            if file.metadata()?.len()
                != location
                    .pack
                    .pack_id()
                    .ok_or(Error::Aborted)?
                    .length_bytes()
            {
                continue;
            }
            // Each cached range is offered to the reader's check under its
            // location's encryption; a refused range moves on to the next.
            if let Some(bytes) = read_verified_range(
                &mut file,
                hash,
                location.offset_bytes,
                location.length_bytes,
            )? && let Ok(stated) = check(Some(location.encryption), &bytes)
            {
                if record_access {
                    let allocated = row.allocated_bytes;
                    save_row(db, &name, row, allocated)?;
                }
                return Ok(Some((stated, bytes)));
            }
        }
        Ok(None)
    }

    /// Whether no indexed range of `hash` may still exist: each one's volume
    /// is online and its pack file is gone.
    pub(super) fn confirms_absent(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        hash: &[u8; 32],
    ) -> Result<bool> {
        let index = self.index(root, false)?;
        let Some(db) = index.as_ref() else {
            return Ok(true);
        };
        let volumes = self.volumes(root, tx, false)?;
        for location in unit_locations_in(tx, hash, LocationRule::Reader)? {
            let Some(row) = Self::row(db, &location.pack.to_string())? else {
                continue;
            };
            if !row
                .ranges
                .iter()
                .any(|range| matches_range(range, hash, location))
            {
                continue;
            }
            let volume = volumes
                .iter()
                .find(|volume| volume.id.0.as_slice() == row.volume_id);
            match volume {
                Some(volume) if volume.pack(location.pack, false)?.is_none() => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Whether [`Self::read_unit`] would find a cached range for `hash`:
    /// an indexed range in a pack file of its full length. The bytes are
    /// not read; a read still verifies them.
    pub(super) fn holds_unit(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        hash: &[u8; 32],
        rule: LocationRule,
    ) -> Result<bool> {
        let index = self.index(root, false)?;
        let Some(db) = index.as_ref() else {
            return Ok(false);
        };
        let volumes = self.volumes(root, tx, false)?;
        for location in unit_locations_in(tx, hash, rule)? {
            let name = location.pack.to_string();
            let Some(row) = Self::row(db, &name)? else {
                continue;
            };
            if !row
                .ranges
                .iter()
                .any(|range| matches_range(range, hash, location))
            {
                continue;
            }
            let Some(volume) = volumes
                .iter()
                .find(|volume| volume.id.0.as_slice() == row.volume_id)
            else {
                continue;
            };
            let Some((_, _, file)) = volume.pack(location.pack, false)? else {
                continue;
            };
            if file.metadata()?.len()
                == location
                    .pack
                    .pack_id()
                    .ok_or(Error::Aborted)?
                    .length_bytes()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn transfer_pack(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        locator: &crate::core::index::PackLocator,
    ) -> Result<Option<Vec<u8>>> {
        let index = self.index(root, false)?;
        let Some(db) = index.as_ref() else {
            return Ok(None);
        };
        let Some(row) = Self::row(db, &locator.pack.to_string())? else {
            return Ok(None);
        };
        if row.ranges.len() != locator.units().len() {
            return Ok(None);
        }
        let volumes = self.volumes(root, tx, false)?;
        let Some(volume) = volumes
            .iter()
            .find(|volume| volume.id.0.as_slice() == row.volume_id)
        else {
            return Ok(None);
        };
        let Some((_, _, file)) = volume.pack(locator.pack, false)? else {
            return Ok(None);
        };
        let pack = locator.pack.pack_id().ok_or(Error::Aborted)?;
        let mut bytes = Vec::new();
        file.take(pack.length_bytes() + 1).read_to_end(&mut bytes)?;
        Ok(locator.pack.matches_payload(&bytes).then_some(bytes))
    }

    /// Report whether a located unit could be installed. An absent locator
    /// is distinct from a known pack whose cache volume is unavailable.
    /// Keep fetched bytes in the cache range of a pack whose locator encrypts
    /// the unit as `encryption`. `None` when no known pack does: another
    /// copy of the unit, under another encryption, must not fill its range.
    pub(super) fn store_unit(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        hash: &[u8; 32],
        encryption: crate::core::index::UnitEncryption,
        data: &[u8],
    ) -> Result<Option<bool>> {
        let Some(location) = unit_locations_in(tx, hash, LocationRule::Reader)?
            .into_iter()
            .find(|location| location.encryption == encryption)
        else {
            return Ok(None);
        };
        self.store_range(root, tx, hash, location, data).map(Some)
    }

    fn store_range(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        hash: &[u8; 32],
        location: UnitLocation,
        data: &[u8],
    ) -> Result<bool> {
        if location.length_bytes != data.len() as u64 {
            return Err(Error::Corrupted(
                "Fetched unit length differs from its locator".into(),
            ));
        }
        let index = self.index(root, true)?;
        let db = index.as_ref().ok_or(Error::Aborted)?;
        let volumes = self.volumes(root, tx, true)?;
        let name = location.pack.to_string();
        let old = Self::row(db, &name)?;
        let Some(volume) = select_volume(db, &volumes, old.as_ref())? else {
            return Ok(false);
        };
        let (directory, path, mut file) =
            volume.pack(location.pack, true)?.ok_or(Error::Aborted)?;
        let pack_length = location
            .pack
            .pack_id()
            .ok_or(Error::Aborted)?
            .length_bytes();
        let mut row = old
            .filter(|row| row.volume_id == volume.id.0)
            .unwrap_or_default();
        let prior = row.allocated_bytes;
        if file.metadata()?.len() != pack_length {
            crate::core::storage::durability::mark_sparse(&file)?;
            file.set_len(pack_length)?;
            row.ranges.clear();
        }
        file.seek(SeekFrom::Start(location.offset_bytes))?;
        file.write_all(data)?;
        file.sync_all()?;
        directory.sync()?;
        row.allocated_bytes = allocated_bytes(&directory.path().join(&path))?;
        row.volume_id = volume.id.0.to_vec();
        if !row
            .ranges
            .iter()
            .any(|range| matches_range(range, hash, location))
        {
            row.ranges.push(LocalCachedRange {
                unit_hash: hash.to_vec(),
                offset_bytes: location.offset_bytes,
                length_bytes: data.len().try_into().map_err(|_| Error::Aborted)?,
            });
        }
        save_row(db, &name, row, prior)?;
        Ok(true)
    }

    pub(super) fn store_pack(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        locator: &PackLocator,
        data: &[u8],
    ) -> Result<()> {
        if !locator.pack.matches_payload(data) {
            return Err(Error::Corrupted(
                "Confirmed staged pack does not match its name".into(),
            ));
        }
        let index = self.index(root, true)?;
        let db = index.as_ref().ok_or(Error::Aborted)?;
        let volumes = self.volumes(root, tx, true)?;
        let name = locator.pack.to_string();
        let old = Self::row(db, &name)?;
        let Some(volume) = select_volume(db, &volumes, old.as_ref())? else {
            return Ok(());
        };
        let (directory, basename) = object_parent(
            &volume.directory,
            &StoreLayout::default(),
            locator.pack,
            true,
        )?
        .ok_or(Error::Aborted)?;
        let mut pending = tempfile::NamedTempFile::new_in(directory.path())?;
        pending.write_all(data)?;
        pending.as_file().sync_all()?;
        let path = directory.path().join(basename);
        pending.persist(&path).map_err(|error| error.error)?;
        directory.sync()?;
        let row = LocalCachedPack {
            volume_id: volume.id.0.to_vec(),
            accessed_epoch_ms: 0,
            allocated_bytes: allocated_bytes(&path)?,
            ranges: locator
                .units()
                .iter()
                .map(|(hash, offset, length)| {
                    Ok(LocalCachedRange {
                        unit_hash: hash.to_vec(),
                        offset_bytes: *offset,
                        length_bytes: (*length).try_into().map_err(|_| Error::Aborted)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        };
        save_row(db, &name, row, old.map_or(0, |row| row.allocated_bytes))
    }

    pub(super) fn release_unit(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        hash: &[u8; 32],
    ) -> Result<u64> {
        use crate::core::storage::durability::punch_unit_range;
        let index = self.index(root, false)?;
        let Some(db) = index.as_ref() else {
            return Ok(0);
        };
        let volumes = self.volumes(root, tx, false)?;
        let mut reclaimed = 0u64;
        for location in unit_locations_in(tx, hash, LocationRule::All)? {
            let name = location.pack.to_string();
            let Some(mut row) = Self::row(db, &name)? else {
                continue;
            };
            let old_ranges = row.ranges.len();
            row.ranges
                .retain(|range| !matches_range(range, hash, location));
            if row.ranges.len() == old_ranges {
                continue;
            }
            let Some(volume) = volumes
                .iter()
                .find(|volume| volume.id.0.as_slice() == row.volume_id)
            else {
                continue;
            };
            let prior = row.allocated_bytes;
            let Some((directory, name_on_disk, file)) = volume.pack(location.pack, false)? else {
                row.ranges.clear();
                row.allocated_bytes = 0;
                replace_reclaimed_row(db, &name, &row, prior)?;
                continue;
            };
            let path = directory.path().join(&name_on_disk);
            if row.ranges.is_empty() {
                drop(file);
                directory.remove(&name_on_disk)?;
                directory.sync()?;
                row.allocated_bytes = 0;
            } else {
                punch_unit_range(&file, location.offset_bytes, location.length_bytes)?;
                row.allocated_bytes = allocated_bytes(&path)?;
            }
            replace_reclaimed_row(db, &name, &row, prior)?;
            reclaimed += prior.saturating_sub(row.allocated_bytes);
        }
        Ok(reclaimed)
    }

    pub(super) fn allocated_bytes(&self, root: &PrivateDirectory) -> Result<u64> {
        let index = self.index(root, false)?;
        let Some(db) = index.as_ref() else {
            return Ok(0);
        };
        let tx = db.begin_read().map_err(database_error)?;
        let volumes = tx.open_table(VOLUMES).map_err(database_error)?;
        let mut allocated = 0u64;
        for entry in volumes.iter().map_err(database_error)? {
            let (_, bytes) = entry.map_err(database_error)?;
            allocated = allocated.saturating_add(bytes.value());
        }
        Ok(allocated)
    }

    pub(super) fn remove_pack(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        pack: ObjectName,
    ) -> Result<()> {
        let index = self.index(root, false)?;
        let Some(db) = index.as_ref() else {
            return Ok(());
        };
        let name = pack.to_string();
        let Some(row) = Self::row(db, &name)? else {
            return Ok(());
        };
        let volumes = self.volumes(root, tx, false)?;
        if let Some(volume) = volumes
            .iter()
            .find(|volume| volume.id.0.as_slice() == row.volume_id)
        {
            remove_pack(db, volume, pack, &name, &row)?;
        }
        Ok(())
    }

    pub(super) fn evict(
        &self,
        root: &PrivateDirectory,
        tx: &impl TxRead,
        budget_bytes: u64,
        protected: &HashSet<[u8; 32]>,
    ) -> Result<CacheEviction> {
        let index = self.index(root, false)?;
        let Some(db) = index.as_ref() else {
            return Ok(CacheEviction::default());
        };
        let volumes = self.volumes(root, tx, false)?;
        let read = db.begin_read().map_err(database_error)?;
        let packs = read.open_table(PACKS).map_err(database_error)?;
        let mut candidates = Vec::new();
        let mut eviction = CacheEviction::default();
        let report = &mut eviction.report;
        for entry in packs.iter().map_err(database_error)? {
            let (key, value) = entry.map_err(database_error)?;
            let row = LocalCachedPack::decode(value.value()).map_err(database_error)?;
            report.cached_bytes = report.cached_bytes.saturating_add(row.allocated_bytes);
            if row.ranges.iter().all(|range| {
                <&[u8; 32]>::try_from(range.unit_hash.as_slice())
                    .is_ok_and(|hash| !protected.contains(hash))
            }) {
                candidates.push((row.accessed_epoch_ms, key.value().to_owned(), row));
            }
        }
        candidates.sort_unstable_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        for (_, name, row) in candidates {
            if report.cached_bytes <= budget_bytes {
                break;
            }
            let Some(volume) = volumes
                .iter()
                .find(|volume| volume.id.0.as_slice() == row.volume_id)
            else {
                continue;
            };
            let pack = ObjectName::parse_checked(&name)?;
            if pack.pack_id().is_none() {
                return Err(Error::Corrupted(
                    "Cache index names a non-pack object".into(),
                ));
            }
            remove_pack(db, volume, pack, &name, &row)?;
            report.cached_bytes -= row.allocated_bytes;
            report.evicted_bytes += row.allocated_bytes;
            report.evicted_units += row.ranges.len() as u64;
            eviction.removed.extend(
                row.ranges.into_iter().filter_map(|range| {
                    Some((range.unit_hash.try_into().ok()?, range.length_bytes))
                }),
            );
        }
        Ok(eviction)
    }
}

fn remove_pack(
    db: &Database,
    volume: &Volume,
    pack: ObjectName,
    name: &str,
    row: &LocalCachedPack,
) -> Result<()> {
    if let Some((directory, basename)) =
        object_parent(&volume.directory, &StoreLayout::default(), pack, false)?
    {
        optional(directory.remove(&basename))?;
        directory.sync()?;
    }
    let write = db.begin_write().map_err(database_error)?;
    write
        .open_table(PACKS)
        .map_err(database_error)?
        .remove(name)
        .map_err(database_error)?;
    update_allocated(&write, &row.volume_id, row.allocated_bytes, 0)?;
    write.commit().map_err(database_error)
}

fn matches_range(range: &LocalCachedRange, hash: &[u8; 32], location: UnitLocation) -> bool {
    range.unit_hash == hash.as_slice()
        && range.offset_bytes == location.offset_bytes
        && u64::from(range.length_bytes) == location.length_bytes
}

fn select_volume<'a>(
    db: &Database,
    volumes: &'a [Volume],
    old: Option<&LocalCachedPack>,
) -> Result<Option<&'a Volume>> {
    if let Some(old) = old {
        return Ok(volumes
            .iter()
            .find(|volume| volume.id.0.as_slice() == old.volume_id));
    }
    let read = db.begin_read().map_err(database_error)?;
    let used = read.open_table(VOLUMES).map_err(database_error)?;
    let mut chosen = None;
    let mut smallest = u64::MAX;
    for volume in volumes {
        let allocated = used
            .get(volume.id.0.as_slice())
            .map_err(database_error)?
            .map_or(0, |bytes| bytes.value());
        if allocated < smallest {
            smallest = allocated;
            chosen = Some(volume);
        }
    }
    Ok(chosen)
}

fn save_row(db: &Database, name: &str, mut row: LocalCachedPack, prior: u64) -> Result<()> {
    let tx = db.begin_write().map_err(database_error)?;
    {
        let mut clock = tx.open_table(ACCESS).map_err(database_error)?;
        let last = clock
            .get(0)
            .map_err(database_error)?
            .map_or(0, |value| value.value());
        row.accessed_epoch_ms = epoch_ms().max(last.saturating_add(1));
        clock
            .insert(0, row.accessed_epoch_ms)
            .map_err(database_error)?;
    }
    tx.open_table(PACKS)
        .map_err(database_error)?
        .insert(name, row.encode_to_vec().as_slice())
        .map_err(database_error)?;
    update_allocated(&tx, &row.volume_id, prior, row.allocated_bytes)?;
    tx.commit().map_err(database_error)
}

fn replace_reclaimed_row(
    db: &Database,
    name: &str,
    row: &LocalCachedPack,
    prior: u64,
) -> Result<()> {
    let tx = db.begin_write().map_err(database_error)?;
    {
        let mut packs = tx.open_table(PACKS).map_err(database_error)?;
        if row.ranges.is_empty() {
            packs.remove(name).map_err(database_error)?;
        } else {
            packs
                .insert(name, row.encode_to_vec().as_slice())
                .map_err(database_error)?;
        }
    }
    update_allocated(&tx, &row.volume_id, prior, row.allocated_bytes)?;
    tx.commit().map_err(database_error)
}

fn update_allocated(
    tx: &redb::WriteTransaction,
    volume: &[u8],
    before: u64,
    after: u64,
) -> Result<()> {
    if before != after {
        let mut rows = tx.open_table(VOLUMES).map_err(database_error)?;
        let used = rows
            .get(volume)
            .map_err(database_error)?
            .map_or(0, |value| value.value());
        rows.insert(volume, used.saturating_sub(before).saturating_add(after))
            .map_err(database_error)?;
    }
    Ok(())
}

pub(super) fn validate_volume_root(
    root: &std::path::Path,
    tx: &impl TxRead,
    volume: &std::path::Path,
) -> Result<()> {
    let paths = paths(tx)?.unwrap_or_else(|| vec![root.join("cache")]);
    if paths
        .iter()
        .any(|path| path.starts_with(volume) || volume.starts_with(path))
    {
        return Err(Error::InvalidConfig(
            "Volume overlaps this device's cache".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_location(
    root: &std::path::Path,
    tx: &impl TxRead,
    location: &crate::core::storage::StoreLocation,
) -> Result<()> {
    let paths = paths(tx)?.unwrap_or_else(|| vec![root.join("cache")]);
    if paths
        .iter()
        .any(|path| super::full_storage::overlaps_volume(path, location))
    {
        return Err(Error::InvalidConfig(
            "Location overlaps this device's cache".into(),
        ));
    }
    Ok(())
}

impl Vault {
    /// Configure dedicated directories for this device's sparse read cache.
    pub fn configure_cache_volumes(&self, paths_to_use: &[PathBuf]) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            let root = self.path.canonicalize()?;
            if paths_to_use.is_empty() || paths_to_use.len() > 64 {
                return Err(Error::InvalidConfig(
                    "Cache requires one to 64 volumes".into(),
                ));
            }
            if paths(&inner.db.read()?)?.is_some() || root.join("cache-index.redb").exists() {
                return Err(Error::AlreadyExists(
                    "Read cache already configured or in use".into(),
                ));
            }
            let mut canonical: Vec<PathBuf> = Vec::new();
            for path in paths_to_use {
                let path = path.canonicalize()?;
                if path.starts_with(&root) && path != root.join("cache")
                    || root.starts_with(&path)
                    || canonical
                        .iter()
                        .any(|other| path.starts_with(other) || other.starts_with(&path))
                {
                    return Err(Error::InvalidConfig(
                        "Cache requires separate volume roots".into(),
                    ));
                }
                if let Some(full) = super::full_storage::configuration(&inner.db.read()?)?
                    && super::full_storage::overlaps_volume(&path, &full.location)
                {
                    return Err(Error::InvalidConfig(
                        "Cache overlaps full device storage".into(),
                    ));
                }
                for store in inner.db.local_stores()? {
                    if super::full_storage::overlaps_volume(&path, &store.location) {
                        return Err(Error::InvalidConfig(
                            "Cache overlaps an announced store".into(),
                        ));
                    }
                }
                canonical.push(path);
            }
            let config = LocalCacheVolumes {
                paths: canonical
                    .iter()
                    .map(|path| {
                        path.to_str().map(str::to_owned).ok_or_else(|| {
                            Error::InvalidConfig("Cache volume path is not UTF-8".into())
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
            };
            for path in canonical {
                Volume::open(
                    PrivateDirectory::vault(&path)?,
                    inner.vault_id,
                    inner.device_id,
                    true,
                )?;
            }
            let tx = inner.db.write()?;
            tx.put_sealed(Table::Settings, CONFIG_KEY, &config.encode_to_vec())?;
            tx.commit()
        })
    }
}

#[cfg(test)]
mod tests;
