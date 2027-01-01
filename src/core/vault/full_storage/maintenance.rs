//! Maintain a device's full storage using authenticated ranges.

use super::*;

impl FullStorage {
    fn repair_from(&self, source: &Self, vault: &Vault) -> Result<()> {
        for locator in vault.known_pack_locators()? {
            let Some(pack) = vault.published_pack_preparation(locator)? else {
                continue;
            };
            let hashes = pack
                .locator
                .units()
                .iter()
                .map(|(hash, _, _)| *hash)
                .collect::<Vec<_>>();
            let live = vault.unretired_units(&hashes)?;
            if live.is_empty() {
                continue;
            }
            let route = self.choose(vault, &pack)?;
            let mut repaired = BTreeMap::new();
            for disk in &self.volumes {
                if !route.volume_ids.contains(&disk.descriptor.volume_id) {
                    continue;
                }
                let mut units = Vec::new();
                for (hash, offset, length) in &pack.locator.units() {
                    if !live.contains(hash)
                        || disk
                            .read_unit(pack.locator.pack, hash, *offset, *length)?
                            .is_some()
                    {
                        continue;
                    }
                    let bytes = if let Some(bytes) = repaired.get(hash) {
                        bytes
                    } else {
                        let mut found = None;
                        for volume in &source.volumes {
                            found = volume.read_unit(pack.locator.pack, hash, *offset, *length)?;
                            if found.is_some() {
                                break;
                            }
                        }
                        repaired
                            .entry(*hash)
                            .or_insert(found.ok_or(Error::ContentUnavailable)?)
                    };
                    units.push((*offset, bytes.clone()));
                }
                if !units.is_empty() {
                    disk.repair_ranges(pack.locator.pack, &units)?;
                }
            }
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.put_sealed(Table::Settings, &pack_key(pack.prepared.pack_id), &route)?;
            tx.commit()?;
        }
        vault.mirror_full_storage_metadata(self)
    }
}

impl Vault {
    fn full_storage_for_maintenance(&self) -> Result<(StoreConfig, Arc<Mutex<()>>)> {
        let mut inner = self.lock_inner()?;
        let config = inner
            .ensure_full_storage(&self.path)?
            .ok_or_else(|| Error::InvalidConfig("Only a Full device has full storage".into()))?;
        Ok((config, inner.full_storage_io.clone()))
    }

    /// Restore missing live ranges on the required full-storage replicas.
    pub fn repair_full_storage(&self) -> Result<()> {
        let (config, guard) = self.full_storage_for_maintenance()?;
        let _lock = guard.lock().map_err(|_| Error::Aborted)?;
        let group = FullStorage::open(self.vault_id()?, &config)?;
        group.repair_from(&group, self)
    }

    /// Add a dedicated directory to full storage and copy the recovery log to it.
    pub fn add_full_storage_volume(&self, path: &Path) -> Result<()> {
        let (mut config, guard) = self.full_storage_for_maintenance()?;
        let _lock = guard.lock().map_err(|_| Error::Aborted)?;
        let id = self.vault_id()?;
        let group = FullStorage::open(id, &config)?;
        let latest = group
            .volumes
            .first()
            .ok_or(Error::ContentUnavailable)?
            .descriptor
            .clone();
        let path = path.canonicalize()?;
        let vault = self.path.canonicalize()?;
        let StoreLocation::Volumes { volumes, .. } = &mut config.location else {
            return Err(Error::Aborted);
        };
        if path.starts_with(&vault)
            || vault.starts_with(&path)
            || volumes
                .iter()
                .any(|volume| path.starts_with(&volume.path) || volume.path.starts_with(&path))
        {
            return Err(Error::InvalidConfig(
                "Full storage requires separate volume roots".into(),
            ));
        }
        validate_dedicated_volume(&*self.lock_inner()?, &path)?;
        let existing = Volume::read_descriptor(&path)?;
        let volume_id = existing
            .as_ref()
            .map_or_else(VolumeId::random, |descriptor| descriptor.volume_id);
        let mut members = latest.volumes.clone();
        if !members.iter().any(|member| member.volume_id == volume_id) {
            members.push(VolumeMember {
                volume_id,
                detached: false,
            });
        }
        volumes.push(VolumeConfig::new(path.clone()));
        config.location.validate_volumes()?;
        let now = self
            .lock_inner()?
            .clock
            .now_ms()
            .max(latest.written_at_epoch_ms.saturating_add(1));
        let next = VolumeDescriptor::new(id, config.id, volume_id, members, latest.copies, now);
        if let Some(descriptor) = existing {
            if descriptor.vault_id != id || descriptor.store_id != config.id {
                return Err(Error::InvalidConfig(
                    "Full storage volume belongs to another group".into(),
                ));
            }
            let disk = Volume::open(&path, id, config.id)?.ok_or(Error::Aborted)?;
            disk.update_descriptor(&next)?;
        } else {
            Volume::initialize(&path, &next)?;
        }
        let target = FullStorage::open(id, &config)?;
        target.repair_from(&group, self)?;
        self.commit_full_storage_topology(&config, &target, &next)
    }

    /// Restore every necessary replica elsewhere, then detach this volume.
    pub fn drain_full_storage_volume(&self, path: &Path) -> Result<()> {
        let (mut config, guard) = self.full_storage_for_maintenance()?;
        let _lock = guard.lock().map_err(|_| Error::Aborted)?;
        let id = self.vault_id()?;
        let group = FullStorage::open(id, &config)?;
        let latest = group
            .volumes
            .first()
            .ok_or(Error::ContentUnavailable)?
            .descriptor
            .clone();
        let path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        let StoreLocation::Volumes { volumes, .. } = &mut config.location else {
            return Err(Error::Aborted);
        };
        let index = volumes
            .iter()
            .position(|volume| volume.path == path)
            .ok_or_else(|| Error::InvalidConfig("Full storage volume is unknown".into()))?;
        let member_id = if let Some(descriptor) = Volume::read_descriptor(&path)? {
            descriptor.volume_id
        } else if volumes.len() == latest.volumes.len() {
            latest.volumes[index].volume_id
        } else {
            return Err(Error::ContentUnavailable);
        };
        volumes[index].detached = true;
        config.location.validate_volumes()?;
        let now = self
            .lock_inner()?
            .clock
            .now_ms()
            .max(latest.written_at_epoch_ms.saturating_add(1));
        let mut members = latest.volumes;
        members
            .iter_mut()
            .find(|member| member.volume_id == member_id)
            .ok_or(Error::Aborted)?
            .detached = true;
        let next =
            VolumeDescriptor::new(id, config.id, latest.volume_id, members, latest.copies, now);
        let target = FullStorage::open(id, &config)?;
        target.repair_from(&group, self)?;
        self.commit_full_storage_topology(&config, &target, &next)
    }

    fn commit_full_storage_topology(
        &self,
        config: &StoreConfig,
        group: &FullStorage,
        next: &VolumeDescriptor,
    ) -> Result<()> {
        for disk in &group.volumes {
            let mut descriptor = next.clone();
            descriptor.volume_id = disk.descriptor.volume_id;
            disk.update_descriptor(&descriptor)?;
        }
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        save_configuration(&tx, config)?;
        tx.commit()
    }
}
