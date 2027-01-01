//! Verified append-only maintenance of complete file replicas.
use super::*;
use cipherfs::core::{FileId, RemotePackPlacement};
use std::collections::BTreeSet;
use std::io::{Seek, SeekFrom};

#[derive(Clone)]
struct VolumeForgetIntent {
    vault_id: cipherfs::core::index::VaultId,
    store_id: StoreId,
    target_id: VolumeId,
    target_path: std::path::PathBuf,
    old_descriptor: VolumeDescriptor,
    new_descriptor: VolumeDescriptor,
    old_config: StoreConfig,
    new_config: StoreConfig,
    phase: u8,
}

fn encode_volume_forget_intent(intent: &VolumeForgetIntent) -> Result<Vec<u8>> {
    use cipherfs::core::wire::metadata_generated as local;
    let target_path = intent
        .target_path
        .to_str()
        .filter(|path| intent.target_path.is_absolute() && path.len() <= 4096)
        .ok_or_else(|| Error::InvalidConfig("Invalid volume forget target path".into()))?;
    let phase = match intent.phase {
        0 => local::LocalVolumeForgetPhase::PublicationPending,
        1 => local::LocalVolumeForgetPhase::CleanupPending,
        _ => return Err(Error::Corrupted("Invalid volume forget phase".into())),
    };
    let value = local::LocalVolumeForgetIntent {
        vault_id: intent.vault_id.0.to_vec(),
        store_id: intent.store_id.0.to_vec(),
        target_volume_id: intent.target_id.0.to_vec(),
        target_path: target_path.into(),
        old_descriptor: intent.old_descriptor.to_bytes()?,
        new_descriptor: intent.new_descriptor.to_bytes()?,
        old_config: Some(cipherfs::core::storage::local_policy::store_to_local(
            &intent.old_config,
        )?),
        new_config: Some(cipherfs::core::storage::local_policy::store_to_local(
            &intent.new_config,
        )?),
        phase: phase as i32,
    };
    let bytes = prost::Message::encode_to_vec(&value);
    if bytes.len() > 1024 * 1024 {
        return Err(Error::InvalidConfig(
            "Volume forget intent exceeds the size limit".into(),
        ));
    }
    Ok(bytes)
}

#[doc(hidden)]
pub fn encode_volume_forget_intent_for_testing(
    vault_id: cipherfs::core::index::VaultId,
    store_id: StoreId,
    target_id: VolumeId,
    target_path: std::path::PathBuf,
    old_descriptor: VolumeDescriptor,
    new_descriptor: VolumeDescriptor,
    old_config: StoreConfig,
    new_config: StoreConfig,
    phase: u8,
) -> Result<Vec<u8>> {
    encode_volume_forget_intent(&VolumeForgetIntent {
        vault_id,
        store_id,
        target_id,
        target_path,
        old_descriptor,
        new_descriptor,
        old_config,
        new_config,
        phase,
    })
}

fn decode_volume_forget_intent(bytes: &[u8]) -> Result<VolumeForgetIntent> {
    use cipherfs::core::wire::metadata_generated as local;
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return Err(Error::Corrupted(
            "Invalid sealed volume forget intent".into(),
        ));
    }
    let value: local::LocalVolumeForgetIntent = cipherfs::core::wire::decode_message(bytes)?;
    let target_path = std::path::PathBuf::from(&value.target_path);
    if !target_path.is_absolute() || value.target_path.len() > 4096 {
        return Err(Error::Corrupted("Invalid volume forget target path".into()));
    }
    let phase = match local::LocalVolumeForgetPhase::try_from(value.phase) {
        Ok(local::LocalVolumeForgetPhase::PublicationPending) => 0,
        Ok(local::LocalVolumeForgetPhase::CleanupPending) => 1,
        _ => return Err(Error::Corrupted("Invalid volume forget phase".into())),
    };
    let old_config = cipherfs::core::storage::local_policy::store_from_local(
        value
            .old_config
            .ok_or_else(|| Error::Corrupted("Missing old volume configuration".into()))?,
    )?;
    let new_config = cipherfs::core::storage::local_policy::store_from_local(
        value
            .new_config
            .ok_or_else(|| Error::Corrupted("Missing new volume configuration".into()))?,
    )?;
    if !matches!(old_config.location, StoreLocation::Volumes { .. })
        || !matches!(new_config.location, StoreLocation::Volumes { .. })
    {
        return Err(Error::Corrupted(
            "Volume forget snapshot is not a volume store".into(),
        ));
    }
    Ok(VolumeForgetIntent {
        vault_id: cipherfs::core::index::VaultId(cipherfs::core::helpers::try_bytes_into(
            &value.vault_id,
        )?),
        store_id: StoreId(cipherfs::core::helpers::try_bytes_into(&value.store_id)?),
        target_id: StoreId(cipherfs::core::helpers::try_bytes_into(
            &value.target_volume_id,
        )?),
        target_path,
        old_descriptor: VolumeDescriptor::parse(&value.old_descriptor)?,
        new_descriptor: VolumeDescriptor::parse(&value.new_descriptor)?,
        old_config,
        new_config,
        phase,
    })
}

fn resume_forget_locked(vault: &Vault, id: StoreId) -> Result<bool> {
    let Some(bytes) = vault.volume_forget_intent(id)? else {
        return Ok(false);
    };
    let mut intent = decode_volume_forget_intent(&bytes)?;
    if intent.vault_id != vault.vault_id()?
        || intent.store_id != id
        || intent.old_descriptor.store_id != id
        || intent.new_descriptor.store_id != id
        || intent.old_descriptor.vault_id != intent.vault_id
        || intent.new_descriptor.vault_id != intent.vault_id
        || intent.old_config.id != id
        || intent.new_config.id != id
        || !intent
            .old_descriptor
            .volumes
            .iter()
            .any(|member| member.volume_id == intent.target_id && member.detached)
        || intent
            .new_descriptor
            .volumes
            .iter()
            .any(|member| member.volume_id == intent.target_id)
        || intent.new_descriptor.volumes.len() + 1 != intent.old_descriptor.volumes.len()
        || intent.phase > 1
    {
        return Err(Error::Corrupted(
            "Volume forget intent identity or topology differs".into(),
        ));
    }
    intent.old_descriptor.validate()?;
    intent.new_descriptor.validate()?;
    let expected_members = intent
        .old_descriptor
        .volumes
        .iter()
        .filter(|member| member.volume_id != intent.target_id)
        .cloned()
        .collect::<Vec<_>>();
    let mut expected_config = intent.old_config.clone();
    let StoreLocation::Volumes { volumes, copies } = &mut expected_config.location else {
        return Err(Error::Corrupted(
            "Volume forget intent has no old group".into(),
        ));
    };
    if !volumes
        .iter()
        .any(|volume| volume.path == intent.target_path)
    {
        return Err(Error::Corrupted("Volume forget target path differs".into()));
    }
    volumes.retain(|volume| volume.path != intent.target_path);
    *copies = intent.new_descriptor.copies;
    if intent.new_descriptor.volumes != expected_members
        || intent.new_descriptor.copies != intent.old_descriptor.copies
        || intent.new_descriptor.written_at_epoch_ms <= intent.old_descriptor.written_at_epoch_ms
        || intent.new_config != expected_config
    {
        return Err(Error::Corrupted(
            "Volume forget intent changes unrelated topology".into(),
        ));
    }
    let current = configured_without_resume(vault, id)?;
    if current != intent.old_config && current != intent.new_config {
        return Err(Error::InvalidConfig(
            "Volume configuration changed during forget".into(),
        ));
    }
    let mut group = VolumeGroupStore::open(&intent.new_config.location).map_err(sync_error)?;
    group.descriptor = intent.new_descriptor.clone();
    group.provisional_topology = true;
    save_topology(vault, intent.old_config.clone(), &group)?;
    if intent.phase == 0 {
        intent.phase = 1;
        vault.set_volume_forget_intent(id, &encode_volume_forget_intent(&intent)?)?;
    }
    vault.forget_volume_path(id, &intent.target_path)?;
    vault.clear_volume_placements(id)?;
    let online = group.online_volumes().map_err(sync_error)?;
    let members =
        RemotePackPlacement::new(id, online.iter().map(|volume| volume.volume_id).collect())?;
    vault.invalidate_volume_content(&members)?;
    vault.clear_volume_forget_intent(id)?;
    Ok(true)
}

/// Finish a durable forget transition before ordinary volume group opening.
pub fn resume_forget_intent(vault: &Vault, id: StoreId) -> Result<bool> {
    let _topology = topology::maintenance(vault.vault_id()?, id).map_err(sync_error)?;
    resume_forget_locked(vault, id)
}

#[derive(Debug, Default, serde::Serialize)]
/// Outcome of checking or changing a volume group.
pub struct VolumeMaintenanceReport {
    /// Whether every checked file has the required replicas.
    pub complete: bool,
    /// Number of files checked.
    pub checked_files_count: u64,
    /// Number of pack copies written.
    pub copied_packs_count: u64,
    /// Ciphertext bytes written for pack copies.
    pub copied_bytes: u64,
    /// Files with content not yet uploaded to this store. Ordinary sync places
    /// them under the current topology, so they do not make a run incomplete.
    pub pending_upload_files_count: u64,
    /// Derived placement rows that changed.
    pub changed_placements_count: u64,
    /// Files whose published content no online disk holds, or that cannot
    /// reach the required copies. Reported paths are capped; see the count.
    pub missing_files_count: u64,
    /// Bounded sample of paths with missing replicas.
    pub missing_paths: Vec<String>,
    /// Physical replicas on online volumes that are retained but redundant
    /// beyond the active replica count. These obsolete replicas remain safe
    /// for historical reads and will be reclaimed by periodic garbage collection.
    #[serde(default)]
    pub obsolete_physical_packs_count: u64,
}

// Pages bound the time the vault lock is held during a walk and the memory of
// a report; placement rows are committed in batches of the same size.
const FILE_PAGE_ROW_COUNT: usize = 512;
const MISSING_PATHS_MAX_COUNT: usize = 1000;

/// What a maintenance run may do to physical objects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// Reconstruct the derived map from what is present; never copy.
    Rebuild,
    /// Copy missing replicas; existing objects are trusted by listed length,
    /// and every copied object is read back and verified.
    Copy,
    /// Read and verify every object on every disk first, then copy.
    Repair,
}

fn configured_without_resume(vault: &Vault, id: StoreId) -> Result<StoreConfig> {
    let config = vault
        .stores()?
        .into_iter()
        .find(|config| config.id == id)
        .ok_or_else(|| Error::InvalidConfig("Store is not configured".into()))?;
    if !matches!(config.location, StoreLocation::Volumes { .. }) {
        return Err(Error::InvalidConfig("Store is not a volume group".into()));
    }
    Ok(config)
}

fn configured(vault: &Vault, id: StoreId) -> Result<StoreConfig> {
    resume_forget_locked(vault, id)?;
    configured_without_resume(vault, id)
}

fn corrupt(path: &Path) -> Error {
    Error::Corrupted(format!(
        "Immutable volume object failed verification: {}",
        path.display()
    ))
}

type Physical = BTreeMap<VolumeId, BTreeSet<ObjectName>>;

/// Pack names whose listed length matches the length their name records.
/// Nothing is read; copies verify their source and their result.
fn listed_packs(group: &VolumeGroupStore) -> Result<Physical> {
    let mut packs = BTreeMap::new();
    for volume in group.online_volumes().map_err(sync_error)? {
        let mut names = BTreeSet::new();
        let mut after = None;
        loop {
            let page = volume
                .directory
                .list("p/", after.as_deref(), 1000)
                .map_err(sync_error)?;
            for entry in &page.entries {
                let Some(name) = crate::sync::engine::supported_object_name(&entry.name) else {
                    continue;
                };
                if name
                    .pack_id()
                    .is_some_and(|pack| pack.length_bytes() == entry.size_bytes)
                {
                    names.insert(name);
                }
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        packs.insert(volume.volume_id, names);
    }
    Ok(packs)
}

fn verified_packs(group: &VolumeGroupStore) -> Result<Physical> {
    let mut packs = BTreeMap::new();
    for volume in group.online_volumes().map_err(sync_error)? {
        let mut names = BTreeSet::new();
        let mut after = None;
        loop {
            let page = volume
                .directory
                .list("", after.as_deref(), 128)
                .map_err(sync_error)?;
            for entry in page.entries {
                let Some(name) = crate::sync::engine::supported_object_name(&entry.name) else {
                    continue;
                };
                if !volume
                    .directory
                    .get_to_writer(&name, &mut std::io::sink())
                    .map_err(sync_error)?
                {
                    return Err(corrupt(&volume.config.path.join(&entry.name)));
                }
                if matches!(name, ObjectName::Pack { .. }) {
                    names.insert(name);
                }
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        packs.insert(volume.volume_id, names);
    }
    Ok(packs)
}

/// Packs one disk lacks for a complete replica of a file.
enum Need {
    Packs(BTreeSet<ObjectName>),
    /// Some unit was never published to this store; ordinary sync uploads it.
    Unpublished,
    /// Some published unit is on no online disk.
    Lost,
}

fn needed_packs(
    vault: &Vault,
    units: &[([u8; 32], u32)],
    locators: &cipherfs::core::vault::PackLocatorIndex,
    present: &BTreeSet<ObjectName>,
    all: &Physical,
) -> Result<Need> {
    let mut needed = BTreeSet::new();
    for (hash, _) in units {
        let locations = locators.locate(hash)?;
        if locations.is_empty() {
            return Ok(Need::Unpublished);
        }
        if locations
            .iter()
            .any(|location| present.contains(&location.pack))
        {
            continue;
        }
        let Some(source) = locations
            .iter()
            .find(|location| all.values().any(|packs| packs.contains(&location.pack)))
        else {
            for location in &locations {
                if vault.pack_waits_in_staging(location.pack)? {
                    return Ok(Need::Unpublished);
                }
            }
            return Ok(Need::Lost);
        };
        needed.insert(source.pack);
    }
    Ok(Need::Packs(needed))
}

/// Add any of these units' published packs that reached an online disk after
/// the inventory was listed. Returns whether anything was found.
fn refresh_published(
    units: &[([u8; 32], u32)],
    locators: &cipherfs::core::vault::PackLocatorIndex,
    online: &[OnlineVolume],
    physical: &mut Physical,
) -> Result<bool> {
    let mut found = false;
    for (hash, _) in units {
        for location in locators.locate(hash)? {
            for volume in online {
                if placement::physically_present(volume, &location.pack)
                    && physical
                        .entry(volume.volume_id)
                        .or_default()
                        .insert(location.pack)
                {
                    found = true;
                }
            }
        }
    }
    Ok(found)
}

/// Visit each retained file once, holding the vault lock one page at a time.
fn for_each_file(vault: &Vault, mut visit: impl FnMut(FileId, &str) -> Result<()>) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let (files, next) = vault.volume_files_page(cursor.as_deref(), FILE_PAGE_ROW_COUNT)?;
        for (file, path) in files {
            if seen.insert(file) {
                visit(file, &path)?;
            }
        }
        match next {
            Some(next) => cursor = Some(next),
            None => return Ok(()),
        }
    }
}

fn record_missing(report: &mut VolumeMaintenanceReport, path: &str) {
    report.missing_files_count += 1;
    if report.missing_paths.len() < MISSING_PATHS_MAX_COUNT {
        report.missing_paths.push(path.to_owned());
    }
}

fn copy_pack(
    group: &VolumeGroupStore,
    source_group: &VolumeGroupStore,
    pack: ObjectName,
    target: VolumeId,
) -> Result<bool> {
    let mut staged = tempfile::tempfile()?;
    let mut found = false;
    for source in source_group.online_volumes().map_err(sync_error)? {
        staged.set_len(0)?;
        staged.seek(SeekFrom::Start(0))?;
        if source
            .directory
            .get_to_writer(&pack, &mut staged)
            .map_err(sync_error)?
        {
            found = true;
            break;
        }
        let path = source.physical_path(&pack).map_err(sync_error)?;
        if path.exists() {
            return Err(corrupt(&path));
        }
    }
    if !found {
        return Err(Error::ContentUnavailable);
    }
    let volume = group
        .online_volumes()
        .map_err(sync_error)?
        .into_iter()
        .find(|volume| volume.volume_id == target)
        .ok_or(Error::ContentUnavailable)?;
    staged.seek(SeekFrom::Start(0))?;
    let created = volume
        .directory
        .put(&pack, &mut staged)
        .map_err(sync_error)?
        == PutResult::Created;
    if !volume
        .directory
        .get_to_writer(&pack, &mut std::io::sink())
        .map_err(sync_error)?
    {
        return Err(corrupt(&volume.physical_path(&pack).map_err(sync_error)?));
    }
    Ok(created)
}

fn maintain(
    vault: &Vault,
    group: &VolumeGroupStore,
    source_group: &VolumeGroupStore,
    pass: Pass,
    mut lease_to_yield: Option<&mut Option<topology::MaintenanceLease>>,
) -> Result<VolumeMaintenanceReport> {
    let online = group.online_volumes().map_err(sync_error)?;
    let copies = usize::from(group.descriptor.copies);
    if online.len() < copies {
        return Err(Error::InvalidConfig(
            "Fewer online volumes than required copies".into(),
        ));
    }
    vault.remember_volume_paths(
        group.descriptor.store_id,
        &source_group.online_volume_paths().map_err(sync_error)?,
    )?;
    let implicit_placement = copies == 1
        && group
            .descriptor
            .volumes
            .iter()
            .filter(|volume| !volume.detached)
            .count()
            == 1;
    let mut physical = if pass == Pass::Repair {
        verified_packs(source_group)?
    } else {
        listed_packs(source_group)?
    };
    if pass != Pass::Rebuild {
        group.reconcile_metadata().map_err(sync_error)?;
    }
    let locators = vault.pack_locator_index()?;
    let mut report = VolumeMaintenanceReport::default();
    if pass == Pass::Rebuild {
        vault.clear_volume_placements(group.descriptor.store_id)?;
    }
    let mut available = online
        .iter()
        .map(|volume| {
            placement::free_bytes(volume)
                .map(|bytes| (volume.volume_id, bytes))
                .map_err(sync_error)
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mut copied_any = false;
    if pass != Pass::Rebuild {
        let mut page_count = 0usize;
        for_each_file(vault, |file, path| {
            page_count += 1;
            if page_count % FILE_PAGE_ROW_COUNT == 0 && pass == Pass::Copy {
                if let Some(lease_slot) = lease_to_yield.as_deref_mut() {
                    if let Some(held) = lease_slot.take() {
                        drop(held);
                        std::thread::yield_now();
                        *lease_slot = Some(
                            topology::maintenance(vault.vault_id()?, group.descriptor.store_id)
                                .map_err(sync_error)?,
                        );
                    }
                }
            }
            let units = vault.volume_file_units(file)?;
            if units.is_empty() {
                return Ok(());
            }
            report.checked_files_count += 1;
            let mut needed = BTreeMap::new();
            let mut refreshed = false;
            let mut index = 0;
            while index < online.len() {
                let volume = &online[index];
                match needed_packs(
                    vault,
                    &units,
                    &locators,
                    &physical[&volume.volume_id],
                    &physical,
                )? {
                    Need::Packs(packs) => {
                        needed.insert(volume.volume_id, packs);
                        index += 1;
                    }
                    Need::Unpublished => {
                        report.pending_upload_files_count += 1;
                        return Ok(());
                    }
                    // Live sync may have uploaded it after the inventory was
                    // listed; look once on the disks before calling it lost.
                    Need::Lost if !refreshed => {
                        refreshed = true;
                        if !refresh_published(&units, &locators, &online, &mut physical)? {
                            record_missing(&mut report, path);
                            return Ok(());
                        }
                        needed.clear();
                        index = 0;
                    }
                    Need::Lost => {
                        record_missing(&mut report, path);
                        return Ok(());
                    }
                }
            }
            let required = |id: &VolumeId| -> u64 {
                needed[id]
                    .iter()
                    .filter_map(ObjectName::pack_id)
                    .map(|pack| pack.length_bytes())
                    .sum()
            };
            let mut chosen: Vec<_> = needed
                .iter()
                .filter(|(_, packs)| packs.is_empty())
                .map(|(id, _)| *id)
                .take(copies)
                .collect();
            if let Some(route) = vault.volume_placement(group.descriptor.store_id, file)? {
                for id in route.volume_ids {
                    if chosen.len() >= copies {
                        break;
                    }
                    if !chosen.contains(&id)
                        && needed.contains_key(&id)
                        && required(&id) <= available[&id]
                    {
                        chosen.push(id);
                    }
                }
            }
            // Completeness has a canonical identity order. Only allocating new
            // replicas depends on changing free space.
            let candidates = placement::spread_order(
                file,
                &online
                    .iter()
                    .map(|volume| (volume.volume_id, available[&volume.volume_id]))
                    .collect::<Vec<_>>(),
            );
            for id in candidates {
                if chosen.len() >= copies {
                    break;
                }
                if !chosen.contains(&id) && required(&id) <= available[&id] {
                    chosen.push(id);
                }
            }
            if chosen.len() < copies {
                record_missing(&mut report, path);
                return Ok(());
            }
            for id in &chosen {
                for pack in &needed[id] {
                    if copy_pack(group, source_group, *pack, *id)? {
                        report.copied_packs_count += 1;
                        let length_bytes = pack.pack_id().ok_or(Error::Aborted)?.length_bytes();
                        report.copied_bytes += length_bytes;
                        let remaining = available.get_mut(id).ok_or(Error::Aborted)?;
                        *remaining = remaining.saturating_sub(length_bytes);
                        copied_any = true;
                    }
                    physical.get_mut(id).ok_or(Error::Aborted)?.insert(*pack);
                }
            }
            Ok(())
        })?;
    }
    if let Some(lease_slot) = lease_to_yield.as_deref_mut() {
        if lease_slot.is_none() && pass == Pass::Copy {
            *lease_slot = Some(
                topology::maintenance(vault.vault_id()?, group.descriptor.store_id)
                    .map_err(sync_error)?,
            );
        }
    }
    // Copying one shared pack can incidentally complete another file. Normalize
    // every map against the final physical snapshot so deleting this derived
    // table reconstructs exactly the same member sets, including after copies
    // decreases leave obsolete physical replicas in place. Only changed rows
    // are written, a page per commit.
    let mut batch = Vec::new();
    let mut rebuild_missing = 0u64;
    for_each_file(vault, |file, path| {
        let units = vault.volume_file_units(file)?;
        if units.is_empty() {
            return Ok(());
        }
        if pass == Pass::Rebuild {
            report.checked_files_count += 1;
        }
        let mut complete = Vec::new();
        for attempt in 0..2 {
            complete.clear();
            for volume in &online {
                match needed_packs(
                    vault,
                    &units,
                    &locators,
                    &physical[&volume.volume_id],
                    &physical,
                )? {
                    Need::Packs(packs) if packs.is_empty() => complete.push(volume.volume_id),
                    Need::Packs(_) | Need::Lost => {}
                    Need::Unpublished => {
                        if pass == Pass::Rebuild {
                            report.pending_upload_files_count += 1;
                        }
                        return Ok(());
                    }
                }
            }
            // Uploaded after the inventory was listed: look once on the disks.
            if complete.len() >= copies
                || attempt == 1
                || !refresh_published(&units, &locators, &online, &mut physical)?
            {
                break;
            }
        }
        complete.sort();
        if complete.len() > copies {
            report.obsolete_physical_packs_count += (complete.len() - copies) as u64;
        }
        complete.truncate(copies);
        if complete.len() == copies {
            if implicit_placement {
                return Ok(());
            }
            batch.push((
                file,
                RemotePackPlacement::new(group.descriptor.store_id, complete)?,
            ));
            if batch.len() >= FILE_PAGE_ROW_COUNT {
                report.changed_placements_count += vault.set_volume_placements(&batch)?;
                batch.clear();
            }
        } else if pass == Pass::Rebuild {
            rebuild_missing += 1;
            if report.missing_paths.len() < MISSING_PATHS_MAX_COUNT {
                report.missing_paths.push(path.to_owned());
            }
        }
        Ok(())
    })?;
    report.changed_placements_count += vault.set_volume_placements(&batch)?;
    report.missing_files_count += rebuild_missing;
    // A copy or repair invalidates the old content cursor: a Full device must
    // offer its retained local bodies during the next ordinary sync.
    // Either way record the members this run saw, so a disk that was absent
    // here is reconciled by ordinary sync when it returns.
    let members = RemotePackPlacement::new(
        group.descriptor.store_id,
        online.iter().map(|volume| volume.volume_id).collect(),
    )?;
    if copied_any || pass == Pass::Repair {
        vault.invalidate_volume_content(&members)?;
    } else {
        vault.remember_volume_online_members(&members)?;
    }
    report.complete = report.missing_files_count == 0;
    Ok(report)
}

fn next_descriptor(group: &mut VolumeGroupStore) -> Result<()> {
    group.invalidate_online_cache();
    group.provisional_topology = true;
    group.descriptor.written_at_epoch_ms = timestamp_ms()?.max(
        group
            .descriptor
            .written_at_epoch_ms
            .checked_add(1)
            .ok_or_else(|| Error::InvalidConfig("Volume topology timestamp overflow".into()))?,
    );
    Ok(())
}

fn save_topology(vault: &Vault, mut config: StoreConfig, group: &VolumeGroupStore) -> Result<()> {
    // A newer descriptor wins after any interruption of this loop. Absent roots
    // are never created, and a returning root is reconciled on its next opening.
    for volume in &group.volumes {
        if !volume.path.is_dir() {
            continue;
        }
        let Some(previous) = read_volume_descriptor(&volume.path)? else {
            continue;
        };
        if previous.vault_id != group.descriptor.vault_id
            || previous.store_id != group.descriptor.store_id
        {
            return Err(Error::InvalidConfig(
                "Volume descriptor identity changed".into(),
            ));
        }
        if previous.written_at_epoch_ms > group.descriptor.written_at_epoch_ms
            || previous.written_at_epoch_ms == group.descriptor.written_at_epoch_ms
                && (previous.volumes != group.descriptor.volumes
                    || previous.copies != group.descriptor.copies)
        {
            return Err(Error::InvalidConfig(
                "A newer or conflicting topology appeared; reopen and retry".into(),
            ));
        }
        let mut descriptor = group.descriptor.clone();
        descriptor.volume_id = previous.volume_id;
        replace_volume_descriptor(&volume.path, &descriptor)?;
    }
    group.invalidate_online_cache();
    config.location = StoreLocation::Volumes {
        volumes: group.volumes.clone(),
        copies: group.descriptor.copies,
    };
    if config.location.has_sole_write_volume() {
        vault.clear_volume_placements(config.id)?;
    }
    vault.add_store(config)
}

/// Verify objects and restore complete replicas on the configured volumes.
pub fn repair_volume_store(vault: &Vault, id: StoreId) -> Result<VolumeMaintenanceReport> {
    let _topology = topology::maintenance(vault.vault_id()?, id).map_err(sync_error)?;
    let config = configured(vault, id)?;
    let group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    maintain(vault, &group, &group, Pass::Repair, None)
}

/// Rebuild the derived placement map from the volume inventory.
pub fn rebuild_volume_map(vault: &Vault, id: StoreId) -> Result<VolumeMaintenanceReport> {
    let _topology = topology::maintenance(vault.vault_id()?, id).map_err(sync_error)?;
    let config = configured(vault, id)?;
    let group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    maintain(vault, &group, &group, Pass::Rebuild, None)
}

/// Change the required replica count and reconcile the group.
pub fn set_volume_copies(
    vault: &Vault,
    id: StoreId,
    copies: u8,
) -> Result<VolumeMaintenanceReport> {
    let mut topology = Some(topology::maintenance(vault.vault_id()?, id).map_err(sync_error)?);
    let config = configured(vault, id)?;
    let mut group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    if copies == 0
        || usize::from(copies)
            > group
                .descriptor
                .volumes
                .iter()
                .filter(|member| !member.detached)
                .count()
    {
        return Err(Error::InvalidConfig(
            "Copies must fit the attached volume count".into(),
        ));
    }
    if group.online_volumes().map_err(sync_error)?.len() < usize::from(copies) {
        return Err(Error::InvalidConfig(
            "Fewer online volumes than required copies".into(),
        ));
    }
    // Publish the target first so files written during the backfill are
    // placed with the new count; an interrupted run is resumed by repeating it.
    if group.descriptor.copies != copies {
        next_descriptor(&mut group)?;
        group.descriptor.copies = copies;
        save_topology(vault, config, &group)?;
    }
    let config = configured(vault, id)?;
    let group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    maintain(vault, &group, &group, Pass::Copy, Some(&mut topology))
}

/// Move required replicas off a volume before detaching it.
pub fn drain_volume(
    vault: &Vault,
    id: StoreId,
    volume_id: VolumeId,
) -> Result<VolumeMaintenanceReport> {
    let _topology = topology::maintenance(vault.vault_id()?, id).map_err(sync_error)?;
    let config = configured(vault, id)?;
    let source_group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    let mut group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    let member = group
        .descriptor
        .volumes
        .iter_mut()
        .find(|member| member.volume_id == volume_id)
        .ok_or_else(|| Error::InvalidConfig("Volume is not a member".into()))?;
    member.detached = true;
    let mut found = false;
    for volume in &mut group.volumes {
        let actual = read_volume_descriptor(&volume.path)?
            .map(|descriptor| descriptor.volume_id)
            .or(vault.volume_path_id(id, &volume.path)?);
        if actual == Some(volume_id) {
            volume.detached = true;
            found = true;
        }
    }
    if !found {
        return Err(Error::InvalidConfig(
            "Absent volume path identity is unknown; reconnect it before draining".into(),
        ));
    }
    next_descriptor(&mut group)?;
    let report = maintain(vault, &group, &source_group, Pass::Copy, None)?;
    if !report.complete {
        return Ok(report);
    }
    // Live writes may still choose the draining disk until the topology is
    // saved. A second pass shortens that window to seconds; a Full device
    // re-offers anything written inside it after the member set shrinks.
    let report = maintain(vault, &group, &source_group, Pass::Copy, None)?;
    if report.complete {
        save_topology(vault, config, &group)?;
    }
    Ok(report)
}

/// Omit a safely drained disk from the bounded active topology. Old objects
/// and its old descriptor remain on that disk for explicit recovery.
pub fn forget_detached_volume(
    vault: &Vault,
    id: StoreId,
    volume_id: VolumeId,
) -> Result<VolumeMaintenanceReport> {
    let _topology = topology::maintenance(vault.vault_id()?, id).map_err(sync_error)?;
    if let Some(bytes) = vault.volume_forget_intent(id)? {
        let pending = decode_volume_forget_intent(&bytes)?;
        if pending.target_id != volume_id {
            return Err(Error::InvalidConfig(
                "Another volume forget is already pending for this store".into(),
            ));
        }
        resume_forget_locked(vault, id)?;
        return Ok(VolumeMaintenanceReport {
            complete: true,
            ..Default::default()
        });
    }
    let config = configured_without_resume(vault, id)?;
    let source = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    let member = source
        .descriptor
        .volumes
        .iter()
        .find(|member| member.volume_id == volume_id)
        .ok_or_else(|| Error::InvalidConfig("Volume is not a member".into()))?;
    if !member.detached {
        return Err(Error::InvalidConfig(
            "Drain the volume before forgetting it".into(),
        ));
    }
    let mut target_path = None;
    for volume in &source.volumes {
        let actual = read_volume_descriptor(&volume.path)?
            .map(|descriptor| descriptor.volume_id)
            .or(vault.volume_path_id(id, &volume.path)?);
        if actual == Some(volume_id) {
            target_path = Some(volume.path.clone());
            break;
        }
    }
    let target_path = target_path
        .ok_or_else(|| Error::InvalidConfig("Detached volume path identity is unknown".into()))?;
    let mut replacement = source.clone();
    replacement
        .volumes
        .retain(|volume| volume.path != target_path);
    replacement
        .descriptor
        .volumes
        .retain(|member| member.volume_id != volume_id);
    replacement.descriptor.volume_id = replacement.descriptor.volumes[0].volume_id;
    next_descriptor(&mut replacement)?;
    replacement.descriptor.validate()?;
    let report = maintain(vault, &replacement, &source, Pass::Repair, None)?;
    if !report.complete {
        return Err(Error::InvalidConfig(
            "Remaining volumes do not hold the required verified copies".into(),
        ));
    }
    let mut new_config = config.clone();
    new_config.location = StoreLocation::Volumes {
        volumes: replacement.volumes.clone(),
        copies: replacement.descriptor.copies,
    };
    let intent = VolumeForgetIntent {
        vault_id: vault.vault_id()?,
        store_id: id,
        target_id: volume_id,
        target_path,
        old_descriptor: source.descriptor.clone(),
        new_descriptor: replacement.descriptor,
        old_config: config,
        new_config,
        phase: 0,
    };
    vault.set_volume_forget_intent(id, &encode_volume_forget_intent(&intent)?)?;
    resume_forget_locked(vault, id)?;
    Ok(report)
}

/// Attach a volume and reconcile it with the existing group.
pub fn add_volume(
    vault: &Vault,
    id: StoreId,
    mut volume: VolumeConfig,
) -> Result<VolumeMaintenanceReport> {
    let _topology = topology::maintenance(vault.vault_id()?, id).map_err(sync_error)?;
    let config = configured(vault, id)?;
    let mut group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    if !volume.path.is_absolute() {
        return Err(Error::InvalidConfig("Volume path must be absolute".into()));
    }
    volume.path = volume.path.canonicalize()?;
    volume.detached = false;
    if group.volumes.iter().any(|existing| {
        existing
            .path
            .canonicalize()
            .is_ok_and(|path| path == volume.path)
    }) {
        // Retrying an interrupted add only needs its metadata.
        group.reconcile_metadata().map_err(sync_error)?;
        remember_metadata_members(vault, &group)?;
        return Ok(VolumeMaintenanceReport {
            complete: true,
            ..Default::default()
        });
    }
    let location = StoreLocation::Volumes {
        volumes: group
            .volumes
            .iter()
            .cloned()
            .chain([volume.clone()])
            .collect(),
        copies: group.descriptor.copies,
    };
    crate::sync::stores::validate_store_location(&vault.info().path, &location)
        .map_err(sync_error)?;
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
            "New volume contains store objects".into(),
        ));
    }
    let volume_id = if let Some(saved) = &saved {
        if saved.vault_id != group.descriptor.vault_id || saved.store_id != id {
            return Err(Error::InvalidConfig(
                "Volume belongs to another store".into(),
            ));
        }
        saved.volume_id
    } else {
        VolumeId::random()
    };
    for existing in &group.volumes {
        let actual = read_volume_descriptor(&existing.path)?
            .map(|descriptor| descriptor.volume_id)
            .or(vault.volume_path_id(id, &existing.path)?);
        if actual == Some(volume_id) {
            return Err(Error::InvalidConfig(
                "Volume identity already configured at another path".into(),
            ));
        }
    }
    if let Some(member) = group
        .descriptor
        .volumes
        .iter()
        .find(|member| member.volume_id == volume_id)
    {
        if member.detached {
            return Err(Error::InvalidConfig(
                "A detached volume must receive a fresh identity before reuse".into(),
            ));
        }
    } else {
        if let Some(saved) = &saved {
            let mut expected = group.descriptor.volumes.clone();
            expected.push(VolumeMember {
                volume_id,
                detached: false,
            });
            if saved.volumes != expected
                || saved.copies != group.descriptor.copies
                || saved.written_at_epoch_ms <= group.descriptor.written_at_epoch_ms
            {
                return Err(Error::InvalidConfig(
                    "Old same-store volume is not an interrupted add".into(),
                ));
            }
        }
        group.descriptor.volumes.push(VolumeMember {
            volume_id,
            detached: false,
        });
    }
    group.volumes.push(volume.clone());
    next_descriptor(&mut group)?;
    let mut descriptor = group.descriptor.clone();
    descriptor.volume_id = volume_id;
    create_volume_descriptor(&volume.path, &descriptor)?;
    // The new descriptor identifies the member before native Directory metadata
    // is copied; persisting the path lets normal retry discover this disk.
    save_topology(vault, config, &group)?;
    // The copy count is unchanged, so every existing file already has its
    // replicas: a new disk needs only the immutable metadata. New files may
    // be placed on it from now on.
    let config = configured(vault, id)?;
    let group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
    group.reconcile_metadata().map_err(sync_error)?;
    remember_metadata_members(vault, &group)?;
    Ok(VolumeMaintenanceReport {
        complete: true,
        ..Default::default()
    })
}

fn remember_metadata_members(vault: &Vault, group: &VolumeGroupStore) -> Result<()> {
    let online = group.online_volumes().map_err(sync_error)?;
    vault.remember_volume_paths(
        group.descriptor.store_id,
        &online
            .iter()
            .map(|volume| (volume.config.path.clone(), volume.volume_id))
            .collect::<Vec<_>>(),
    )?;
    let members = RemotePackPlacement::new(
        group.descriptor.store_id,
        online.iter().map(|volume| volume.volume_id).collect(),
    )?;
    vault.remember_volume_online_members(&members)
}

#[cfg(all(test, unix))]
mod journal_tests {
    use super::*;

    #[test]
    fn volume_forget_journal_decodes_frozen_phases_and_rejects_overflow() -> Result<()> {
        for (phase, fixture) in [
            (
                0,
                include_str!("../../../tests/sync/fixtures/volume-forget-publication-pending.hex"),
            ),
            (
                1,
                include_str!("../../../tests/sync/fixtures/volume-forget-cleanup-pending.hex"),
            ),
        ] {
            let bytes = hex::decode(fixture.trim())
                .map_err(|_| Error::Corrupted("Invalid frozen journal hex".into()))?;
            let intent = decode_volume_forget_intent(&bytes)?;
            assert_eq!(intent.vault_id.0, [1; 16]);
            assert_eq!(intent.store_id.0, [2; 16]);
            assert_eq!(intent.target_id.0, [3; 16]);
            assert_eq!(intent.target_path, std::path::Path::new("/old"));
            assert_eq!(intent.phase, phase);
            assert_eq!(intent.old_descriptor.written_at_epoch_ms, 100);
            assert_eq!(intent.new_descriptor.written_at_epoch_ms, 101);
            assert_eq!(encode_volume_forget_intent(&intent)?, bytes);

            // A prost enum narrows this to phase 1 or 2 without the wire profile.
            // Mutate the original occurrence rather than adding a duplicate.
            assert_eq!(&bytes[bytes.len() - 2..], &[0x48, phase + 1]);
            let mut oversized = bytes[..bytes.len() - 1].to_vec();
            oversized.extend_from_slice(&[0x81 + phase, 0x80, 0x80, 0x80, 0x10]);
            assert!(matches!(
                decode_volume_forget_intent(&oversized),
                Err(Error::Corrupted(message)) if message.contains("declared wire width")
            ));
        }
        Ok(())
    }
}
