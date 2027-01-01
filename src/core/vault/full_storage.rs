//! Full device storage uses the Directory layout and keeps its own placement.

use super::*;
use crate::core::{
    StoreId,
    storage::{
        StoreConfig, StoreLocation, VolumeConfig,
        metadata_store::{LocationRule, unit_locations_in},
        volume_descriptor::{VolumeDescriptor, VolumeId, VolumeMember},
    },
};
use prost::Message;
use std::{
    collections::HashSet,
    io::{Read, Seek, SeekFrom},
    path::Path,
};
use volume::Volume;

mod maintenance;
#[cfg(feature = "sync")]
mod rebuild;
pub(super) mod volume;

const CONFIG_KEY: &[u8] = b"full-storage/v1";
const LOG_PREFIX: &[u8] = b"full-storage-log/v1/";

fn log_key(volume: VolumeId, author: &DeviceId) -> Vec<u8> {
    [LOG_PREFIX, &volume.0, &author.0].concat()
}

pub(super) fn configuration(tx: &impl TxRead) -> Result<Option<StoreConfig>> {
    tx.get_sealed::<Vec<u8>>(Table::Settings, CONFIG_KEY)?
        .map(|bytes| {
            let config =
                crate::core::wire::metadata_generated::LocalStoreConfig::decode(bytes.as_slice())
                    .map_err(|_| Error::Corrupted("Full storage configuration differs".into()))?;
            crate::core::storage::local_policy::store_from_local(config)
        })
        .transpose()
}

fn save_configuration(tx: &WriteTx<'_>, config: &StoreConfig) -> Result<()> {
    let local = crate::core::storage::local_policy::store_to_local(config)?;
    tx.put_sealed(Table::Settings, CONFIG_KEY, &local.encode_to_vec())
}

pub(super) fn archived_original(
    tx: &impl TxRead,
    reference: crate::core::index::SegmentRef,
    require_copies: bool,
) -> Result<Option<Vec<u8>>> {
    let Some(config) = configuration(tx)? else {
        return Ok(None);
    };
    let storage = FullStorage::open(tx.identity()?.vault_id, &config)?;
    let required = if require_copies { storage.copies } else { 1 };
    let mut found = 0;
    for volume in &storage.volumes {
        if let Some(original) = volume.archived_original(reference)? {
            found += 1;
            if found == required {
                return Ok(Some(original));
            }
        }
    }
    Ok(None)
}

struct FullStorage {
    store_id: StoreId,
    copies: usize,
    implicit_placement: bool,
    volumes: Vec<Volume>,
}

impl FullStorage {
    fn open(vault: VaultId, config: &StoreConfig) -> Result<Self> {
        let StoreLocation::Volumes { volumes, copies } = &config.location else {
            return Err(Error::Corrupted(
                "Full storage is not a volume group".into(),
            ));
        };
        let mut online = Vec::new();
        let mut identities = std::collections::BTreeSet::new();
        for volume in volumes.iter().filter(|volume| !volume.detached) {
            if let Some(disk) = Volume::open(&volume.path, vault, config.id)?
                && disk
                    .descriptor
                    .volumes
                    .iter()
                    .any(|member| member.volume_id == disk.descriptor.volume_id && !member.detached)
            {
                if !identities.insert(disk.descriptor.volume_id) {
                    return Err(Error::Corrupted(
                        "Duplicate full storage volume identity".into(),
                    ));
                }
                online.push(disk);
            }
        }
        Ok(Self {
            store_id: config.id,
            copies: usize::from(*copies),
            implicit_placement: config.location.has_sole_write_volume(),
            volumes: online,
        })
    }

    fn write_metadata(&self, name: ObjectName, bytes: &[u8]) -> Result<()> {
        if self.volumes.len() < self.copies {
            return Err(Error::ContentUnavailable);
        }
        for volume in &self.volumes {
            volume.put(name, bytes)?;
        }
        Ok(())
    }
}

/// Look up a range in the device's full storage via its authenticated locator.
/// Every copy on every volume is offered to `check`, each with its
/// location's encryption, and the first it accepts is returned.
pub(super) fn read_unit(
    tx: &impl TxRead,
    hash: &[u8; 32],
    rule: LocationRule,
    check: &mut crate::core::storage::UnitCheck<'_>,
) -> Result<Option<(crate::core::storage::StatedEncryption, Vec<u8>)>> {
    let Some(config) = configuration(tx)? else {
        return Ok(None);
    };
    let locations = unit_locations_in(tx, hash, rule)?;
    if locations.is_empty() {
        return Ok(None);
    }
    let group = FullStorage::open(tx.identity()?.vault_id, &config)?;
    for unit in locations {
        for disk in &group.volumes {
            if let Some(bytes) =
                disk.read_unit(unit.pack, hash, unit.offset_bytes, unit.length_bytes)?
                && let Ok(stated) = check(Some(unit.encryption), &bytes)
            {
                return Ok(Some((stated, bytes)));
            }
        }
    }
    Ok(None)
}

/// Whether every attached volume of this device's full storage is online and
/// holds none of the packs the unit is located in; true without full storage.
pub(super) fn confirms_absent(tx: &impl TxRead, hash: &[u8; 32]) -> Result<bool> {
    let Some(config) = configuration(tx)? else {
        return Ok(true);
    };
    let StoreLocation::Volumes { volumes, .. } = &config.location else {
        return Ok(false);
    };
    let group = FullStorage::open(tx.identity()?.vault_id, &config)?;
    if group.volumes.len() != volumes.iter().filter(|volume| !volume.detached).count() {
        return Ok(false);
    }
    for unit in unit_locations_in(tx, hash, LocationRule::Reader)? {
        for disk in &group.volumes {
            if disk.pack(unit.pack)?.is_some() {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Whether full storage holds a copy of the unit, without checking it.
pub(super) fn holds_unit(tx: &impl TxRead, hash: &[u8; 32], rule: LocationRule) -> Result<bool> {
    Ok(read_unit(tx, hash, rule, &mut |stated, _| Ok(stated))?.is_some())
}

pub(super) fn release_unit(
    tx: &impl TxRead,
    hash: &[u8; 32],
    is_live: &dyn Fn(&[u8; 32]) -> Result<bool>,
) -> Result<u64> {
    let Some(config) = configuration(tx)? else {
        return Ok(0);
    };
    let mut selected = Vec::new();
    for unit in unit_locations_in(tx, hash, LocationRule::All)? {
        let pack = unit.pack.pack_id().ok_or(Error::Aborted)?;
        if let Some(catalogue) =
            tx.get_sealed::<super::remote_packs::Catalogue>(Table::Settings, &catalogue_key(pack))?
        {
            if catalogue.0.pack != unit.pack {
                return Err(Error::Corrupted(
                    "Full storage catalogue names a different pack".into(),
                ));
            }
            selected.push((unit, catalogue.0));
        }
    }
    if selected.is_empty() {
        return Ok(0);
    }
    let group = FullStorage::open(tx.identity()?.vault_id, &config)?;
    let mut released = 0u64;
    for (unit, catalogue) in selected {
        let mut keep_pack = false;
        for (neighbor, _, _) in &catalogue.units() {
            if neighbor != hash && is_live(neighbor)? {
                keep_pack = true;
                break;
            }
        }
        for volume in &group.volumes {
            released +=
                volume.release_range(unit.pack, unit.offset_bytes, unit.length_bytes, keep_pack)?;
        }
    }
    Ok(released)
}

fn initialize_group(
    vault: VaultId,
    paths: Vec<PathBuf>,
    copies: u8,
    now_ms: u64,
) -> Result<StoreConfig> {
    let volumes = paths.into_iter().map(VolumeConfig::new).collect::<Vec<_>>();
    let location = StoreLocation::Volumes { volumes, copies };
    location.validate_volumes()?;
    let StoreLocation::Volumes { volumes, .. } = &location else {
        return Err(Error::Aborted);
    };
    let existing = volumes
        .iter()
        .map(|volume| Volume::read_descriptor(&volume.path))
        .collect::<Result<Vec<_>>>()?;
    let saved = existing.iter().flatten().next();
    let store_id = saved.map_or_else(StoreId::random, |saved| saved.store_id);
    let members = saved.map_or_else(
        || {
            volumes
                .iter()
                .map(|_| VolumeMember {
                    volume_id: VolumeId::random(),
                    detached: false,
                })
                .collect::<Vec<_>>()
        },
        |saved| saved.volumes.clone(),
    );
    if members.len() != volumes.len() || members.iter().any(|member| member.detached) {
        return Err(Error::InvalidConfig("Full storage topology differs".into()));
    }
    let now_ms = saved.map_or(now_ms, |saved| saved.written_at_epoch_ms);
    let descriptors = members
        .iter()
        .map(|member| {
            VolumeDescriptor::new(
                vault,
                store_id,
                member.volume_id,
                members.clone(),
                copies,
                now_ms,
            )
        })
        .collect::<Vec<_>>();
    for (actual, expected) in existing.iter().zip(&descriptors) {
        if actual.as_ref().is_some_and(|actual| actual != expected) {
            return Err(Error::InvalidConfig(
                "Full storage volume identity differs".into(),
            ));
        }
    }
    for (volume, expected) in volumes.iter().zip(&descriptors) {
        Volume::initialize(&volume.path, expected)?;
    }
    Ok(StoreConfig::new(store_id, location))
}

/// `path` canonicalized as far as it exists, so that a path not yet created
/// and a canonical one compare in the same spelling; on Windows only the
/// canonical spelling carries the `\\?\` prefix.
fn resolved(path: &Path) -> std::path::PathBuf {
    if let Ok(canonical) = path.canonicalize() {
        return canonical;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => resolved(parent).join(name),
        _ => path.to_owned(),
    }
}

pub(super) fn overlaps_volume(path: &Path, location: &StoreLocation) -> bool {
    let path = resolved(path);
    let overlaps = |directory: &Path| {
        let root = resolved(directory);
        path.starts_with(&root) || root.starts_with(&path)
    };
    match location {
        StoreLocation::Directory { path, .. } => overlaps(path),
        StoreLocation::Volumes { volumes, .. } => {
            volumes.iter().any(|volume| overlaps(&volume.path))
        }
        _ => false,
    }
}

fn validate_dedicated_volume(inner: &VaultInner, path: &Path) -> Result<()> {
    super::cache_storage::validate_volume_root(
        inner.owner_lease()?.vault_path(),
        &inner.db.read()?,
        path,
    )?;
    for store in inner.db.local_stores()? {
        if overlaps_volume(path, &store.location) {
            return Err(Error::InvalidConfig(
                "Full storage overlaps an announced store".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_announced_location(
    db: &MetadataStore,
    location: &StoreLocation,
) -> Result<()> {
    if let Some(config) = configuration(&db.read()?)?
        && let StoreLocation::Volumes { volumes, .. } = config.location
        && volumes
            .iter()
            .any(|volume| overlaps_volume(&volume.path, location))
    {
        return Err(Error::InvalidConfig(
            "Announced store overlaps full device storage".into(),
        ));
    }
    Ok(())
}

impl Vault {
    /// Select dedicated directories for full storage before its first publication.
    pub fn configure_full_storage(&self, directories: &[PathBuf], copies: u8) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let mut inner = self.lock_inner()?;
            let vault_path = self.path.canonicalize()?;
            let mut paths = Vec::with_capacity(directories.len());
            for directory in directories {
                let path = directory.canonicalize()?;
                if (path.starts_with(&vault_path) && path != vault_path.join("storage"))
                    || vault_path.starts_with(&path)
                    || paths
                        .iter()
                        .any(|other: &PathBuf| path.starts_with(other) || other.starts_with(&path))
                {
                    return Err(Error::InvalidConfig(
                        "Full storage requires separate volume roots".into(),
                    ));
                }
                validate_dedicated_volume(&inner, &path)?;
                paths.push(path);
            }
            let tx = inner.db.read()?;
            if configuration(&tx)?.is_some() {
                return Err(Error::AlreadyExists("Full storage is configured".into()));
            }
            drop(tx);
            let config = initialize_group(inner.vault_id, paths, copies, inner.clock.now_ms())?;
            let tx = inner.db.write()?;
            save_configuration(&tx, &config)?;
            tx.commit()?;
            inner.full_storage_configured = true;
            drop(inner);
            self.set_role(Role::Full)
        })
    }
}

impl VaultInner {
    pub(super) fn load_full_storage_configuration(&mut self) -> Result<()> {
        self.full_storage_configured = configuration(&self.db.read()?)?.is_some();
        self.schedule_full_storage_metadata();
        Ok(())
    }

    pub(super) fn schedule_full_storage_metadata(&mut self) {
        if self.full_storage_configured && self.own_role() == crate::core::Role::Full {
            self.full_storage_pending = true;
            self.publisher_signal.request();
        }
    }

    fn ensure_full_storage(&mut self, vault_path: &Path) -> Result<Option<StoreConfig>> {
        if self.own_role() != crate::core::Role::Full {
            return Ok(None);
        }
        if let Some(config) = configuration(&self.db.read()?)? {
            self.full_storage_configured = true;
            return Ok(Some(config));
        }
        let root = crate::core::owner::private::PrivateDirectory::vault(vault_path)?;
        let storage = root.child("storage", true)?;
        root.sync()?;
        let path = storage.path().to_owned();
        validate_dedicated_volume(self, &path)?;
        let config = initialize_group(self.vault_id, vec![path], 1, self.clock.now_ms())?;
        let tx = self.db.write()?;
        save_configuration(&tx, &config)?;
        tx.commit()?;
        self.full_storage_configured = true;
        Ok(Some(config))
    }
}

const PACK_PREFIX: &[u8] = b"full-storage-pack/v1/";
const CATALOGUE_PREFIX: &[u8] = b"full-storage-catalogue/v1/";

fn catalogue_key(pack: crate::core::PackId) -> Vec<u8> {
    [CATALOGUE_PREFIX, &pack.to_bytes()].concat()
}

/// Packs held in full storage, in key order, after an earlier page's last
/// pack. Reads keys only; a catalogue is opened only for a pack that needs it.
pub(super) fn catalogue_page(
    tx: &impl TxRead,
    after: Option<crate::core::PackId>,
    limit: usize,
) -> Result<Vec<crate::core::PackId>> {
    let start = match after {
        Some(pack) => [catalogue_key(pack), vec![0]].concat(),
        None => CATALOGUE_PREFIX.to_vec(),
    };
    let end = [CATALOGUE_PREFIX, &[255; 81]].concat();
    tx.range_raw(Table::Settings, &start, Some(&end), limit)?
        .into_iter()
        .map(|(key, _)| crate::core::PackId::from_bytes(&key[CATALOGUE_PREFIX.len()..]))
        .collect()
}

/// The frozen catalogue of a pack held in full storage.
pub(super) fn catalogue(
    tx: &impl TxRead,
    pack: crate::core::PackId,
) -> Result<Option<crate::core::index::PackLocator>> {
    Ok(tx
        .get_sealed::<super::remote_packs::Catalogue>(Table::Settings, &catalogue_key(pack))?
        .map(|catalogue| catalogue.0))
}

/// An authenticated return journal can still reuse local bytes from an
/// abandoned branch whose shared locators have been rolled back.
pub(super) fn read_return_unit(tx: &impl TxRead, hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
    let Some(config) = configuration(tx)? else {
        return Ok(None);
    };
    let group = FullStorage::open(tx.identity()?.vault_id, &config)?;
    let end = [CATALOGUE_PREFIX, &[255; 81]].concat();
    let mut result = None;
    tx.visit_sealed::<super::remote_packs::Catalogue>(
        Table::Settings,
        CATALOGUE_PREFIX,
        Some(&end),
        |_, locator| {
            if result.is_some() {
                return Ok(());
            }
            if let Some((_, offset, length)) =
                locator.0.units().iter().find(|(unit, _, _)| unit == hash)
            {
                for volume in &group.volumes {
                    if let Some(bytes) = volume.read_unit(locator.0.pack, hash, *offset, *length)? {
                        result = Some(bytes);
                        break;
                    }
                }
            }
            Ok(())
        },
    )?;
    Ok(result)
}

fn pack_key(pack: crate::core::PackId) -> Vec<u8> {
    [PACK_PREFIX, &pack.to_bytes()].concat()
}

impl FullStorage {
    fn choose(&self, vault: &Vault, pack: &PreparedRemotePack) -> Result<RemotePackPlacement> {
        self.choose_with_free(vault, pack, &mut BTreeMap::new())
    }

    fn choose_with_free(
        &self,
        vault: &Vault,
        pack: &PreparedRemotePack,
        free_cache: &mut BTreeMap<VolumeId, (u64, u64)>,
    ) -> Result<RemotePackPlacement> {
        if self.volumes.len() < self.copies {
            return Err(Error::ContentUnavailable);
        }
        let mut files = BTreeMap::new();
        if !self.implicit_placement {
            if let Some(file) = pack.file {
                files.insert(file, pack.prepared.pack_id.length_bytes());
            } else {
                for (unit, _, length) in &pack.locator.units() {
                    for owner in vault.volume_unit_files(unit)? {
                        *files.entry(owner).or_insert(0) += length;
                    }
                }
            }
        }
        let mut preferred = BTreeMap::<VolumeId, u64>::new();
        for (file, length) in &files {
            if let Some(route) = vault.volume_placement(self.store_id, *file)? {
                for volume in route.volume_ids {
                    *preferred.entry(volume).or_default() += length;
                }
            }
        }
        let mut choices = Vec::new();
        let mut existing_on = HashSet::new();
        for volume in &self.volumes {
            let id = volume.descriptor.volume_id;
            let (free, total) = if let Some(&cached) = free_cache.get(&id) {
                cached
            } else {
                let (free, total) = super::staging_space::filesystem_space(volume.path())?;
                #[cfg(all(test, feature = "sync"))]
                let (free, total) =
                    crate::core::volumes::placement::simulated_capacity(volume.path())
                        .map_err(|error| Error::Other(error.to_string()))?
                        .map_or((free, total), |capacity| (capacity, capacity));
                free_cache.insert(id, (free, total));
                (free, total)
            };
            if volume.pack(pack.locator.pack)?.is_some() {
                existing_on.insert(id);
                choices.push((
                    std::cmp::Reverse(true),
                    std::cmp::Reverse(preferred.get(&id).copied().unwrap_or(0)),
                    std::cmp::Reverse(free),
                    id,
                ));
            } else if free.saturating_sub(total / 20) >= pack.prepared.pack_id.length_bytes() {
                choices.push((
                    std::cmp::Reverse(false),
                    std::cmp::Reverse(preferred.get(&id).copied().unwrap_or(0)),
                    std::cmp::Reverse(free),
                    id,
                ));
            }
        }
        choices.sort_unstable();
        if choices.len() < self.copies {
            return Err(Error::StorageFull);
        }
        let chosen: Vec<VolumeId> = choices
            .into_iter()
            .take(self.copies)
            .map(|(_, _, _, id)| id)
            .collect();
        let pack_len = pack.prepared.pack_id.length_bytes();
        for &id in &chosen {
            if !existing_on.contains(&id)
                && let Some((free, _)) = free_cache.get_mut(&id)
            {
                *free = free.saturating_sub(pack_len);
            }
        }
        let route = RemotePackPlacement::new(self.store_id, chosen)?;
        for file in files.into_keys() {
            vault.set_volume_placement(file, &route)?;
        }
        Ok(route)
    }

    fn write_pack(
        &self,
        pack: &PreparedRemotePack,
        mut source: impl Read + Seek,
        route: &RemotePackPlacement,
    ) -> Result<()> {
        let identity = pack.prepared.pack_id;
        let length = identity.length_bytes();
        let mut checked = source.by_ref().take(length + 1);
        let mut digest = blake3::Hasher::new();
        digest.update_reader(&mut checked)?;
        if checked.limit() != 1 || *digest.finalize().as_bytes() != identity.hash() {
            return Err(Error::Corrupted(
                "Full storage transfer does not match the pack identity".into(),
            ));
        }
        for volume in self
            .volumes
            .iter()
            .filter(|volume| route.volume_ids.contains(&volume.descriptor.volume_id))
        {
            volume.put_with(pack.locator.pack, |file| {
                source.seek(SeekFrom::Start(0))?;
                if std::io::copy(&mut source.by_ref().take(length), file)? != length {
                    return Err(Error::Corrupted(
                        "Full storage source pack length changed".into(),
                    ));
                }
                Ok(())
            })?;
            // The replica must be the named pack, byte for byte.
            let file = volume
                .pack(pack.locator.pack)?
                .ok_or(Error::ContentUnavailable)?;
            let mut replica = Read::take(file, length + 1);
            let mut digest = blake3::Hasher::new();
            digest.update_reader(&mut replica)?;
            if replica.limit() != 1 || *digest.finalize().as_bytes() != identity.hash() {
                return Err(Error::Corrupted(
                    "A full storage replica is missing a transferred unit".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Exact bytes for transferring a complete original pack to an announced store.
/// Ordinary device reads use authenticated unit ranges instead.
pub(super) fn transfer_bytes(
    tx: &impl TxRead,
    pack: &PreparedRemotePack,
) -> Result<Option<Vec<u8>>> {
    let Some(route) =
        tx.get_sealed::<RemotePackPlacement>(Table::Settings, &pack_key(pack.prepared.pack_id))?
    else {
        return Ok(None);
    };
    let config = configuration(tx)?
        .ok_or_else(|| Error::Corrupted("Full storage placement has no configuration".into()))?;
    let group = FullStorage::open(tx.identity()?.vault_id, &config)?;
    for volume in group
        .volumes
        .iter()
        .filter(|volume| route.volume_ids.contains(&volume.descriptor.volume_id))
    {
        if let Some(file) = volume.pack(pack.locator.pack)? {
            let mut bytes = Vec::new();
            file.take(pack.prepared.pack_id.length_bytes() + 1)
                .read_to_end(&mut bytes)?;
            if pack.locator.pack.matches_payload(&bytes) {
                return Ok(Some(bytes));
            }
        }
    }
    Ok(None)
}

impl Vault {
    #[cfg(any(feature = "iroh-p2p", all(feature = "serve", feature = "sync")))]
    pub(crate) fn flush_full_recovery_boundary(&self, version: &VersionId) -> Result<()> {
        {
            let mut inner = self.lock_inner()?;
            if inner.own_role() != Role::Full {
                return Ok(());
            }
            {
                let tx = inner.db.read()?;
                if let Some(stored) = tx.version(version)?
                    && version_mirrored(&tx, &stored)?
                {
                    return Ok(());
                }
            }
            inner.full_storage_pending = true;
        }
        self.flush_full_storage()
    }

    pub(super) fn replicate_full_peer_packs(&self, cancelled: impl Fn() -> bool) -> Result<()> {
        let candidates = {
            let inner = self.lock_inner()?;
            if inner.own_role() != Role::Full {
                return Ok(());
            }
            let tx = inner.db.read()?;
            let marks = positions::content_marks(&tx)?;
            let mut candidates = BTreeMap::<crate::core::PackId, HashSet<[u8; 32]>>::new();
            for (origin, frontier) in tx.all_frontiers()? {
                let mark = marks.get(&origin).copied().unwrap_or(0);
                for seq in tx.version_seqs(&origin, mark, frontier.applied_seq)? {
                    for version in tx.seg_versions(&origin, seq)? {
                        if tx.retired(&version)?.is_some() {
                            continue;
                        }
                        let Some(version) = tx.version(&version)? else {
                            continue;
                        };
                        let Some(body) = version.record.content() else {
                            continue;
                        };
                        for unit in &body.units {
                            if contains_unit(&tx, &unit.id)? {
                                continue;
                            }
                            for location in unit_locations_in(&tx, &unit.id, LocationRule::Reader)?
                            {
                                let pack = location.pack.pack_id().ok_or(Error::Aborted)?;
                                if pack.owner() != inner.device_id {
                                    candidates.entry(pack).or_default().insert(unit.id);
                                }
                            }
                        }
                    }
                }
            }
            candidates
        };
        if candidates.is_empty() {
            return Ok(());
        }
        crate::core::audit::scope::work_found(crate::core::audit::AuditOperation::Prefetch);
        if cancelled() {
            return Ok(());
        }
        let locators = self.known_pack_locators()?;
        let (config, cas, io, vault_id) = {
            let mut inner = self.lock_inner()?;
            let Some(config) = inner.ensure_full_storage(&self.path)? else {
                return Ok(());
            };
            (
                config,
                Arc::clone(&inner.cas),
                inner.full_storage_io.clone(),
                inner.vault_id,
            )
        };
        let group = FullStorage::open(vault_id, &config)?;
        if group.volumes.len() < group.copies {
            return Ok(());
        }
        for locator in locators {
            if cancelled() {
                break;
            }
            let Some(pack) = locator.pack.pack_id() else {
                continue;
            };
            let Some(needed) = candidates.get(&pack) else {
                continue;
            };
            // A pack with units under a scheme this build does not open
            // cannot be rebuilt and verified here: it is passed over before
            // any fetch, every round, until an upgrade opens it. It is not
            // reported as held.
            if locator.groups.iter().any(|group| !group.scheme.is_opened()) {
                tracing::debug!(
                    error_code = "full_storage_unsupported_scheme",
                    "Full storage passes over a pack with an unopened content scheme"
                );
                continue;
            }
            {
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                let mut complete = true;
                for hash in needed {
                    if !contains_unit(&tx, hash)? {
                        complete = false;
                        break;
                    }
                }
                if complete {
                    continue;
                }
            }
            let Some(prepared) = self.published_pack_preparation(locator)? else {
                continue;
            };
            let mut data = vec![0; pack.length_bytes() as usize];
            let mut complete = true;
            for (hash, offset, length) in &prepared.locator.units() {
                if cancelled() {
                    return Ok(());
                }
                let bytes = match cas.get_chunk_for_full_storage(hash, *length) {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) | Err(Error::ContentUnavailable | Error::NetworkError(_)) => {
                        complete = false;
                        break;
                    }
                    Err(error) => return Err(error),
                };
                let end = offset.checked_add(*length).ok_or(Error::Aborted)?;
                data.get_mut(*offset as usize..end as usize)
                    .ok_or(Error::Aborted)?
                    .copy_from_slice(&bytes);
            }
            if !complete {
                continue;
            }
            let _io = io.lock().map_err(|_| Error::Aborted)?;
            {
                let inner = self.lock_inner()?;
                if inner.own_role() != Role::Full || confirmed(&inner.db.read()?, pack)? {
                    continue;
                }
            }
            let route = match group.choose(self, &prepared) {
                Ok(route) => route,
                Err(Error::ContentUnavailable | Error::StorageFull) => continue,
                Err(error) => return Err(error),
            };
            group.write_pack(&prepared, std::io::Cursor::new(data), &route)?;
            self.mirror_full_storage_metadata(&group)?;
            cas.remove_mirrored_pack(&prepared.locator)?;
            {
                let inner = self.lock_inner()?;
                let tx = inner.db.write()?;
                tx.put_sealed(Table::Settings, &pack_key(pack), &route)?;
                tx.put_sealed(
                    Table::Settings,
                    &catalogue_key(pack),
                    &super::remote_packs::Catalogue(prepared.locator.clone()),
                )?;
                tx.commit()?;
            }
        }
        Ok(())
    }

    /// Publish pending Full storage packs and recovery metadata.
    pub fn flush_full_storage(&self) -> Result<()> {
        let io = {
            let inner = self.lock_inner()?;
            if inner.own_role() != crate::core::Role::Full {
                return Ok(());
            }
            inner.full_storage_io.clone()
        };
        // The active publisher clears the pending flag after claiming the work.
        // An explicit flush must wait until that mirror finishes.
        let _lock = io.lock().map_err(|_| Error::Aborted)?;
        let config = {
            let mut inner = self.lock_inner()?;
            if !inner.full_storage_pending {
                return Ok(());
            }
            let Some(config) = inner.ensure_full_storage(&self.path)? else {
                return Ok(());
            };
            inner.full_storage_pending = false;
            config
        };
        let result = self.write_full_storage(&config);
        let mut inner = self.lock_inner()?;
        if result.is_err() {
            inner.full_storage_pending = true;
        }
        inner.restore_full_storage_pending()?;
        result
    }

    pub(super) fn flush_full_storage_all(&self) -> Result<()> {
        const FULL_FLUSH_PACK_LIMIT: usize = 512;
        loop {
            let io = {
                let inner = self.lock_inner()?;
                if inner.own_role() != crate::core::Role::Full {
                    return Ok(());
                }
                inner.full_storage_io.clone()
            };
            let _lock = io.lock().map_err(|_| Error::Aborted)?;
            let config = {
                let mut inner = self.lock_inner()?;
                let Some(config) = inner.ensure_full_storage(&self.path)? else {
                    return Ok(());
                };
                inner.full_storage_pending = false;
                config
            };
            let result = self.write_full_storage_limited(&config, FULL_FLUSH_PACK_LIMIT);
            let mut inner = self.lock_inner()?;
            if result.is_err() {
                inner.full_storage_pending = true;
            }
            inner.restore_full_storage_pending()?;
            drop(inner);
            result?;
            if self.ready_full_storage_packs_limited(1)?.is_empty() {
                return Ok(());
            }
        }
    }

    fn write_full_storage(&self, config: &StoreConfig) -> Result<()> {
        self.write_full_storage_limited(config, 128)
    }

    fn write_full_storage_limited(&self, config: &StoreConfig, limit: usize) -> Result<()> {
        let _drain = self.begin_staging_drain()?;
        let group = FullStorage::open(self.vault_id()?, config)?;
        let ready = self.ready_full_storage_packs_limited(limit)?;
        let mut free_cache = BTreeMap::new();
        let mut planned = Vec::with_capacity(ready.len());
        for pack in ready {
            let route = group.choose_with_free(self, &pack, &mut free_cache)?;
            planned.push((pack, route));
        }
        let copied: Vec<(PreparedRemotePack, RemotePackPlacement)> = if planned.len() <= 1
            || group.volumes.len() <= 1
        {
            for (pack, route) in &planned {
                let source =
                    super::remote_packs::open_staged_spool(&self.path, pack.prepared.pack_id)?;
                group.write_pack(pack, source, route)?;
            }
            planned
        } else if group.copies == 1 {
            // Group by destination HDD so each physical disk gets one dedicated
            // sequential writer thread with zero cross-disk blocking.
            let mut by_volume: BTreeMap<VolumeId, Vec<(PreparedRemotePack, RemotePackPlacement)>> =
                BTreeMap::new();
            for (pack, route) in planned {
                let target = route.volume_ids[0];
                by_volume.entry(target).or_default().push((pack, route));
            }
            let group_ref = &group;
            let vault_path = &self.path;
            let results: Vec<Result<Vec<(PreparedRemotePack, RemotePackPlacement)>>> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = by_volume
                        .into_values()
                        .map(|items| {
                            scope.spawn(move || {
                                for (pack, route) in &items {
                                    let source = super::remote_packs::open_staged_spool(
                                        vault_path,
                                        pack.prepared.pack_id,
                                    )?;
                                    group_ref.write_pack(pack, source, route)?;
                                }
                                Ok(items)
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|handle| handle.join().map_err(|_| Error::Aborted)?)
                        .collect()
                });
            let mut out = Vec::new();
            for group_items in results {
                out.extend(group_items?);
            }
            out
        } else {
            let workers = group.volumes.len().clamp(1, 8).min(planned.len());
            let chunk_size = planned.len().div_ceil(workers);
            let mut slices = Vec::with_capacity(workers);
            let mut iter = planned.into_iter();
            loop {
                let slice: Vec<_> = iter.by_ref().take(chunk_size).collect();
                if slice.is_empty() {
                    break;
                }
                slices.push(slice);
            }
            let group_ref = &group;
            let vault_path = &self.path;
            let results: Vec<Result<Vec<(PreparedRemotePack, RemotePackPlacement)>>> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = slices
                        .into_iter()
                        .map(|items| {
                            scope.spawn(move || {
                                for (pack, route) in &items {
                                    let source = super::remote_packs::open_staged_spool(
                                        vault_path,
                                        pack.prepared.pack_id,
                                    )?;
                                    group_ref.write_pack(pack, source, route)?;
                                }
                                Ok(items)
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|handle| handle.join().map_err(|_| Error::Aborted)?)
                        .collect()
                });
            let mut out = Vec::new();
            for group_items in results {
                out.extend(group_items?);
            }
            out
        };
        // Recovery originals go to all online disks before the vault loses
        // its only staging reference to these pack bytes.
        self.mirror_full_storage_metadata(&group)?;
        const COMMIT_CHUNK: usize = 128;
        for chunk in copied.chunks(COMMIT_CHUNK) {
            {
                let inner = self.lock_inner()?;
                if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
                    return Err(Error::PermissionDenied(
                        "Revoked device keeps staged packs".into(),
                    ));
                }
                let stores: Vec<_> = inner
                    .db
                    .local_stores()?
                    .into_iter()
                    .map(|store| store.id)
                    .collect();
                let tx = inner.db.write()?;
                for (prepared, route) in chunk {
                    let pack = prepared.prepared.pack_id;
                    tx.put_sealed(Table::Settings, &pack_key(pack), route)?;
                    tx.put_sealed(
                        Table::Settings,
                        &catalogue_key(pack),
                        &super::remote_packs::Catalogue(prepared.locator.clone()),
                    )?;
                    super::remote_packs::finish_full_storage_transfer(&tx, prepared, &stores)?;
                }
                tx.commit()?;
                for (prepared, _) in chunk {
                    let pack = prepared.prepared.pack_id;
                    super::remote_packs::remove_full_storage_spool(&self.path, pack.slot())?;
                    inner.staging_space.transferred();
                }
            }
        }
        Ok(())
    }

    fn mirror_full_storage_metadata(&self, storage: &FullStorage) -> Result<()> {
        use crate::core::work_metrics::{Counter::FullLogMirrorDuration, timed};

        timed(FullLogMirrorDuration, || {
            self.write_full_recovery_metadata(storage)
        })
    }

    fn write_full_recovery_metadata(&self, storage: &FullStorage) -> Result<()> {
        let envelope = self.recovery_envelope(crate::core::LogicalArtifactLimits::default())?;
        let frontiers = self.local_frontier()?;
        if !frontiers.is_empty() && !storage.volumes.is_empty() {
            // Determine each volume's starting sequence per frontier without
            // holding the vault lock across applied_source_reference.
            let saved_positions: Vec<Vec<Option<Vec<u8>>>> = {
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                storage
                    .volumes
                    .iter()
                    .map(|volume| {
                        frontiers
                            .iter()
                            .map(|entry| {
                                let key = log_key(volume.descriptor.volume_id, &entry.device);
                                tx.get_sealed::<Vec<u8>>(Table::Settings, &key)
                            })
                            .collect::<Result<Vec<_>>>()
                    })
                    .collect::<Result<Vec<_>>>()?
            };
            let mut per_volume_plans: Vec<Vec<(usize, u64)>> =
                Vec::with_capacity(storage.volumes.len());
            let mut global_min_seq: BTreeMap<DeviceId, u64> = BTreeMap::new();
            for saved_row in saved_positions {
                let mut plan = Vec::new();
                for (entry_idx, (entry, saved)) in frontiers.iter().zip(saved_row).enumerate() {
                    let mut first = 1u64;
                    if let Some(saved) = saved {
                        let (seq, hash) = saved.split_at_checked(8).ok_or_else(|| {
                            Error::Corrupted("Full storage log position differs".into())
                        })?;
                        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(seq)?);
                        if self
                            .applied_source_reference(entry.device, seq)?
                            .is_some_and(|source| source.hash.as_slice() == hash)
                        {
                            first = seq.saturating_add(1);
                        }
                    }
                    if first <= entry.seq {
                        plan.push((entry_idx, first));
                        global_min_seq
                            .entry(entry.device)
                            .and_modify(|cur| *cur = (*cur).min(first))
                            .or_insert(first);
                    }
                }
                per_volume_plans.push(plan);
            }
            // Encode every needed segment once rather than once per volume.
            let mut encoded_segments: BTreeMap<(DeviceId, u64), (ObjectName, Vec<u8>)> =
                BTreeMap::new();
            for entry in &frontiers {
                let Some(&min_seq) = global_min_seq.get(&entry.device) else {
                    continue;
                };
                for seq in min_seq..=entry.seq {
                    let Some(wire) = self.held_segment_bytes(&entry.device, seq)? else {
                        continue;
                    };
                    let container = crate::core::index::container::encode(&[&wire])?;
                    let name = ObjectName::segment_container(entry.device, seq, seq, &container)?;
                    encoded_segments.insert((entry.device, seq), (name, container));
                }
            }
            // Write all volumes in parallel (one thread per physical HDD).
            let frontiers_ref = &frontiers;
            let segments_ref = &encoded_segments;
            let results: Vec<Result<Vec<(Vec<u8>, Vec<u8>)>>> = std::thread::scope(|scope| {
                let handles: Vec<_> = storage
                    .volumes
                    .iter()
                    .zip(per_volume_plans)
                    .map(|(volume, plan)| {
                        scope.spawn(move || {
                            let mut updates = Vec::with_capacity(plan.len());
                            for (entry_idx, first) in plan {
                                let entry = &frontiers_ref[entry_idx];
                                for seq in first..=entry.seq {
                                    if let Some((name, container)) =
                                        segments_ref.get(&(entry.device, seq))
                                    {
                                        volume.put(*name, container)?;
                                    }
                                }
                                let key = log_key(volume.descriptor.volume_id, &entry.device);
                                let current = [&entry.seq.to_be_bytes()[..], &entry.hash].concat();
                                updates.push((key, current));
                            }
                            Ok(updates)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().map_err(|_| Error::Aborted)?)
                    .collect()
            });
            let mut all_updates = Vec::new();
            for group in results {
                all_updates.extend(group?);
            }
            if !all_updates.is_empty() {
                let inner = self.lock_inner()?;
                let tx = inner.db.write()?;
                for (key, current) in all_updates {
                    tx.put_sealed(Table::Settings, &key, &current)?;
                }
                tx.commit()?;
            }
        }
        if let Some((name, bytes)) = envelope {
            storage.write_metadata(name, &bytes)?;
        }
        Ok(())
    }
}

pub(super) fn confirmed(tx: &impl TxRead, pack: crate::core::PackId) -> Result<bool> {
    Ok(tx
        .get_sealed::<RemotePackPlacement>(Table::Settings, &pack_key(pack))?
        .is_some())
}

pub(super) fn contains_unit(tx: &impl TxRead, hash: &[u8; 32]) -> Result<bool> {
    for location in unit_locations_in(tx, hash, LocationRule::Reader)? {
        let pack = location.pack.pack_id().ok_or(Error::Aborted)?;
        if confirmed(tx, pack)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn contains_body(tx: &impl TxRead, body: &ContentBody) -> Result<bool> {
    for unit in &body.units {
        if !contains_unit(tx, &unit.id)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn version_mirrored(tx: &impl TxRead, version: &StoredVersion) -> Result<bool> {
    let Some(config) = configuration(tx)? else {
        return Ok(false);
    };
    if tx.segment_hash(&version.device, version.seq)?.is_none() {
        return Ok(false);
    }
    let group = FullStorage::open(tx.identity()?.vault_id, &config)?;
    let mut confirmed = 0;
    for volume in &group.volumes {
        let key = log_key(volume.descriptor.volume_id, &version.device);
        let Some(saved) = tx.get_sealed::<Vec<u8>>(Table::Settings, &key)? else {
            continue;
        };
        let (seq, hash) = saved
            .split_at_checked(8)
            .ok_or_else(|| Error::Corrupted("Full storage log position differs".into()))?;
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(seq)?);
        let hash: [u8; 32] = crate::core::helpers::try_bytes_into(hash)?;
        if seq >= version.seq && tx.segment_hash(&version.device, seq)? == Some(hash) {
            confirmed += 1;
        }
    }
    Ok(confirmed >= group.copies)
}

#[cfg(test)]
mod tests;
