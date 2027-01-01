//! Whole-file selection and bounded outstanding ciphertext reservations.
use super::*;
use crate::sync::object_store::VolumeAvailable;
use cipherfs::core::{FileId, PreparedRemotePack, RemotePackPlacement};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Seek, SeekFrom};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{OnceLock, RwLock};

/// New ciphertext that one disk receives before the next equally free disk
/// takes over; one regular pack.
const STICKY_QUANTUM_BYTES: u64 = 6 * 1024 * 1024;
static TEST_CAPACITIES: OnceLock<RwLock<BTreeMap<PathBuf, u64>>> = OnceLock::new();

/// Inject a transient capacity observation for acceptance harnesses.
/// The override is keyed by the exact volume path and is never serialized.
#[doc(hidden)]
pub fn set_volume_capacity_for_testing(
    path: &FsPath,
    capacity_bytes: Option<u64>,
) -> ObjectStoreResult<()> {
    let mut capacities = TEST_CAPACITIES
        .get_or_init(Default::default)
        .write()
        .map_err(|_| ObjectStoreError::Transport("Test capacity provider lock poisoned"))?;
    if let Some(capacity) = capacity_bytes {
        capacities.insert(
            path.canonicalize().unwrap_or_else(|_| path.to_path_buf()),
            capacity,
        );
    } else {
        capacities.remove(&path.canonicalize().unwrap_or_else(|_| path.to_path_buf()));
    }
    Ok(())
}

pub(in crate::core) fn simulated_capacity(path: &FsPath) -> ObjectStoreResult<Option<u64>> {
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    TEST_CAPACITIES
        .get_or_init(Default::default)
        .read()
        .map(|capacities| capacities.get(&path).copied())
        .map_err(|_| ObjectStoreError::Transport("Test capacity provider lock poisoned"))
}

/// Units by plaintext length.
type Units = BTreeMap<[u8; 32], u32>;
struct FileReservation {
    placement: RemotePackPlacement,
    missing: BTreeMap<VolumeId, Units>,
}
#[derive(Default)]
pub(super) struct Reservations {
    files: BTreeMap<FileId, FileReservation>,
    reserved_bytes: BTreeMap<VolumeId, u64>,
    injected_used_bytes: BTreeMap<VolumeId, u64>,
    /// Position of the disk currently receiving new files within the near-best tier.
    sticky_rotation: usize,
    /// New ciphertext placed on that disk since the last rotation.
    sticky_bytes: u64,
}
/// Space the units' stored copies may take: each copy is at most its
/// plaintext plus nonce and tag, whatever scheme encodes it.
fn sum(units: &Units) -> u64 {
    units
        .values()
        .map(|plain_len| {
            u64::from(*plain_len) + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)
        })
        .sum()
}

fn used_bytes(root: &Path) -> ObjectStoreResult<u64> {
    let mut bytes = 0u64;
    for item in std::fs::read_dir(root)? {
        let item = item?;
        let metadata = item.metadata()?;
        let size = if metadata.is_dir() {
            used_bytes(&item.path())?
        } else {
            metadata.len()
        };
        bytes = bytes.checked_add(size).ok_or(ObjectStoreError::Integrity)?;
    }
    Ok(bytes)
}
fn measured_used_bytes(volume: &OnlineVolume) -> ObjectStoreResult<u64> {
    #[cfg(test)]
    CAPACITY_SCANS.with(|count| count.set(count.get() + 1));
    used_bytes(&volume.config.path)
}
pub(super) fn free_bytes(volume: &OnlineVolume) -> ObjectStoreResult<u64> {
    if let Some(capacity) = simulated_capacity(&volume.config.path)? {
        return Ok(capacity
            .saturating_sub(measured_used_bytes(volume)?)
            .saturating_sub(capacity / 20));
    }
    #[cfg(unix)]
    {
        let stat = rustix::fs::statvfs(&volume.config.path).map_err(std::io::Error::from)?;
        let available = stat.f_bavail.saturating_mul(stat.f_frsize);
        let reserve = stat.f_blocks.saturating_mul(stat.f_frsize) / 20;
        Ok(available.saturating_sub(reserve))
    }
    #[cfg(windows)]
    {
        let (available, total) = windows_disk_space(&volume.config.path)?;
        Ok(available.saturating_sub(total / 20))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(ObjectStoreError::Unsupported(
            "volume capacity on this operating system",
        ))
    }
}

/// Bytes available to this user and total bytes of the volume holding `path`.
#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_disk_space(path: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let (mut available, mut total) = (0u64, 0u64);
    // SAFETY: the path is NUL terminated and both out-pointers address live
    // locals; the free-bytes total is optional and passed as null.
    let succeeded = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            &mut total,
            std::ptr::null_mut(),
        )
    };
    if succeeded == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((available, total))
}

/// Order disks for a new replica of one file. Disks within 2% of the most
/// free space are equally good and are ordered per file by a rendezvous hash,
/// so new files and copies spread across them instead of all landing on the
/// single freest disk; clearly fuller disks follow by free space.
pub(super) fn spread_order(file: FileId, available: &[(VolumeId, u64)]) -> Vec<VolumeId> {
    let best = available.iter().map(|(_, bytes)| *bytes).max().unwrap_or(0);
    let floor = best - best / 50;
    let mut ranked: Vec<_> = available
        .iter()
        .map(|(id, bytes)| {
            let near_best = *bytes >= floor;
            let mut hasher = blake3::Hasher::new();
            hasher.update(file.as_bytes());
            hasher.update(id.as_bytes());
            let score = *hasher.finalize().as_bytes();
            (
                std::cmp::Reverse(near_best),
                std::cmp::Reverse(if near_best { 0 } else { *bytes }),
                score,
                *id,
            )
        })
        .collect();
    ranked.sort();
    ranked.into_iter().map(|(_, _, _, id)| id).collect()
}

/// Disks within 2% of the most free space, keeping their order by identity,
/// followed by clearly fuller ones by free space. Unlike [`spread_order`] the
/// leader of the first tier is the same for every file until `rotation`
/// advances, so small files share one open pack instead of diluting the write
/// stream across all equally free disks.
pub(super) fn sticky_order(available: &[(VolumeId, u64)], rotation: usize) -> Vec<VolumeId> {
    let best = available.iter().map(|(_, bytes)| *bytes).max().unwrap_or(0);
    let floor = best - best / 50;
    let mut near: Vec<_> = available
        .iter()
        .filter(|(_, bytes)| *bytes >= floor)
        .map(|(id, _)| *id)
        .collect();
    near.sort();
    if !near.is_empty() {
        let shift = rotation % near.len();
        near.rotate_left(shift);
    }
    let mut rest: Vec<_> = available
        .iter()
        .filter(|(_, bytes)| *bytes < floor)
        .map(|(id, bytes)| (std::cmp::Reverse(*bytes), *id))
        .collect();
    rest.sort();
    near.extend(rest.into_iter().map(|(_, id)| id));
    near
}

pub(super) fn physically_present(volume: &OnlineVolume, name: &ObjectName) -> bool {
    let Some(identity) = name.pack_id() else {
        return false;
    };
    volume
        .physical_path(name)
        .and_then(|path| Ok(std::fs::metadata(path)?))
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == identity.length_bytes())
}

impl VolumeGroupStore {
    pub(super) fn reset_capacity_observation(&self) -> ObjectStoreResult<()> {
        self.reservations
            .lock()
            .map_err(|_| ObjectStoreError::Transport("Volume reservation lock poisoned"))?
            .injected_used_bytes
            .clear();
        Ok(())
    }
    /// Serialize injected-capacity measurements with our physical publications.
    /// Real volumes continue using statvfs; only the directory-based test
    /// capacity needs a once-per-round walk and subsequent write accounting.
    pub(super) fn capacity_write(
        &self,
        volume: &OnlineVolume,
        length_bytes: u64,
        write: impl FnOnce() -> ObjectStoreResult<PutResult>,
    ) -> ObjectStoreResult<PutResult> {
        if simulated_capacity(&volume.config.path)?.is_none() {
            return write();
        }
        let mut state = self
            .reservations
            .lock()
            .map_err(|_| ObjectStoreError::Transport("Volume reservation lock poisoned"))?;
        let result = write()?;
        if result == PutResult::Created {
            if let Some(used) = state.injected_used_bytes.get_mut(&volume.volume_id) {
                *used = used
                    .checked_add(length_bytes)
                    .ok_or(ObjectStoreError::Integrity)?;
            }
        }
        Ok(result)
    }
    fn valid_placement(&self, placement: &RemotePackPlacement) -> ObjectStoreResult<()> {
        if placement.store_id != self.descriptor.store_id
            || !RemotePackPlacement::new(placement.store_id, placement.volume_ids.clone())
                .is_ok_and(|canonical| canonical == *placement)
            || placement.volume_ids.iter().any(|id| {
                !self
                    .descriptor
                    .volumes
                    .iter()
                    .any(|member| member.volume_id == *id && !member.detached)
            })
        {
            return Err(ObjectStoreError::InvalidConfiguration(
                "Invalid whole-file placement",
            ));
        }
        Ok(())
    }
    pub(super) fn prepare_placement(
        &self,
        file: FileId,
        units: &[([u8; 32], u32)],
        cached: Option<&RemotePackPlacement>,
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<RemotePackPlacement> {
        let copies = usize::from(self.descriptor.copies);
        if let Some(cached) = cached {
            if self.valid_placement(cached).is_ok() && cached.volume_ids.len() == copies {
                let online_ids = self.online_volume_ids()?.unwrap_or_default();
                if cached.volume_ids.iter().all(|id| online_ids.contains(id)) {
                    let state = self.reservations.lock().map_err(|_| {
                        ObjectStoreError::Transport("Volume reservation lock poisoned")
                    })?;
                    if !state.files.contains_key(&file) {
                        return Ok(cached.clone());
                    }
                }
            }
        }
        let online = self.online_volumes()?;
        if online.len() < copies {
            return Err(ObjectStoreError::InvalidConfiguration(
                "Fewer online volumes than required copies",
            ));
        }
        let units: Units = units.iter().copied().collect();
        let required_length_bytes = sum(&units);
        let mut locations = BTreeMap::new();
        for hash in units.keys() {
            locations.insert(
                *hash,
                locators
                    .locate(hash)
                    .map_err(|_| ObjectStoreError::Integrity)?,
            );
        }
        let missing: BTreeMap<_, Units> = online
            .iter()
            .map(|volume| {
                let absent = units
                    .iter()
                    .filter(|(hash, _)| {
                        !locations[*hash]
                            .iter()
                            .any(|location| physically_present(volume, &location.pack))
                    })
                    .map(|(hash, length)| (*hash, *length))
                    .collect();
                (volume.volume_id, absent)
            })
            .collect();
        let mut state = self
            .reservations
            .lock()
            .map_err(|_| ObjectStoreError::Transport("Volume reservation lock poisoned"))?;
        for volume in &online {
            if simulated_capacity(&volume.config.path)?.is_some()
                && !state.injected_used_bytes.contains_key(&volume.volume_id)
            {
                let used = measured_used_bytes(volume)?;
                state.injected_used_bytes.insert(volume.volume_id, used);
            }
        }
        let previous = state.files.get(&file);
        let hint = previous
            .map(|row| &row.placement)
            .or(cached)
            .filter(|hint| self.valid_placement(hint).is_ok());
        let available = online
            .iter()
            .map(|volume| {
                let own = previous
                    .and_then(|row| row.missing.get(&volume.volume_id))
                    .map_or(0, sum);
                let reserved = state
                    .reserved_bytes
                    .get(&volume.volume_id)
                    .copied()
                    .unwrap_or(0)
                    .saturating_sub(own);
                Ok(VolumeAvailable {
                    volume_id: volume.volume_id,
                    path: volume.config.path.clone(),
                    available_bytes: match simulated_capacity(&volume.config.path)? {
                        Some(capacity) => capacity
                            .saturating_sub(state.injected_used_bytes[&volume.volume_id])
                            .saturating_sub(capacity / 20),
                        None => free_bytes(volume)?,
                    }
                    .saturating_sub(reserved),
                })
            })
            .collect::<ObjectStoreResult<Vec<_>>>()?;
        // A derived hint may predate a remote copies change or completed drain.
        // Existing complete replicas are authoritative; a valid cached set only
        // anchors a file whose newest version has not reached any complete disk.
        let mut chosen: Vec<_> = if units.is_empty() {
            Vec::new()
        } else {
            missing
                .iter()
                .filter(|(_, units)| units.is_empty())
                .map(|(id, _)| *id)
                .take(copies)
                .collect()
        };
        if let Some(hint) = hint {
            for id in &hint.volume_ids {
                if chosen.len() >= copies {
                    break;
                }
                if !chosen.contains(id) && online.iter().any(|volume| volume.volume_id == *id) {
                    chosen.push(*id);
                }
            }
        }
        chosen.truncate(copies);
        let mut order = sticky_order(
            &available
                .iter()
                .map(|volume| (volume.volume_id, volume.available_bytes))
                .collect::<Vec<_>>(),
            state.sticky_rotation,
        );
        order.sort_by_key(|id| sum(&missing[id]));
        for id in order {
            let Some(volume) = available.iter().find(|volume| volume.volume_id == id) else {
                continue;
            };
            if chosen.len() >= copies {
                break;
            }
            if !chosen.contains(&volume.volume_id)
                && sum(&missing[&volume.volume_id]) <= volume.available_bytes
            {
                chosen.push(volume.volume_id);
            }
        }
        if chosen.len() < copies
            || chosen.iter().any(|id| {
                sum(&missing[id])
                    > available
                        .iter()
                        .find(|volume| volume.volume_id == *id)
                        .map_or(0, |volume| volume.available_bytes)
            })
        {
            return Err(ObjectStoreError::VolumeCapacity {
                required_length_bytes,
                volumes: available,
            });
        }
        let placement = RemotePackPlacement::new(self.descriptor.store_id, chosen)
            .map_err(|_| ObjectStoreError::Integrity)?;
        if let Some(old) = state.files.remove(&file) {
            for (id, units) in old.missing {
                let total = state.reserved_bytes.entry(id).or_default();
                *total = total.saturating_sub(sum(&units));
            }
        }
        let mut reserved = BTreeMap::new();
        state.sticky_bytes = state.sticky_bytes.saturating_add(required_length_bytes);
        if state.sticky_bytes >= STICKY_QUANTUM_BYTES {
            state.sticky_bytes = 0;
            state.sticky_rotation = state.sticky_rotation.wrapping_add(1);
        }
        for id in &placement.volume_ids {
            let units = missing[id].clone();
            *state.reserved_bytes.entry(*id).or_default() += sum(&units);
            reserved.insert(*id, units);
        }
        state.files.insert(
            file,
            FileReservation {
                placement: placement.clone(),
                missing: reserved,
            },
        );
        Ok(placement)
    }
    pub(super) fn complete_version_placement(
        &self,
        units: &[([u8; 32], u32)],
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<RemotePackPlacement>> {
        let copies = usize::from(self.descriptor.copies);
        let mut complete = self.online_volumes()?;
        for (hash, _) in units {
            let locations = locators
                .locate(hash)
                .map_err(|_| ObjectStoreError::Integrity)?;
            complete.retain(|volume| {
                locations
                    .iter()
                    .any(|location| physically_present(volume, &location.pack))
            });
            if complete.len() < copies {
                return Ok(None);
            }
        }
        if complete.len() < copies {
            return Ok(None);
        }
        RemotePackPlacement::new(
            self.descriptor.store_id,
            complete
                .into_iter()
                .take(copies)
                .map(|volume| volume.volume_id)
                .collect(),
        )
        .map(Some)
        .map_err(|_| ObjectStoreError::Integrity)
    }

    pub(super) fn confirm_placement(
        &self,
        name: &ObjectName,
        placement: &RemotePackPlacement,
    ) -> ObjectStoreResult<bool> {
        self.valid_placement(placement)?;
        let online = self.online_volumes()?;
        let targets: Vec<_> = online
            .iter()
            .filter(|volume| placement.volume_ids.contains(&volume.volume_id))
            .collect();
        if targets.len() < usize::from(self.descriptor.copies) {
            return Ok(false);
        }
        for volume in targets {
            if !volume.directory.get_to_writer(name, &mut std::io::sink())? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub(super) fn put_placed_pack(
        &self,
        prepared: &PreparedRemotePack,
        placement: &RemotePackPlacement,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<PutResult> {
        self.valid_placement(placement)?;
        let name = prepared.locator.pack;
        let online = self.online_volumes()?;
        let targets: Vec<_> = online
            .iter()
            .filter(|volume| placement.volume_ids.contains(&volume.volume_id))
            .collect();
        if targets.len() < usize::from(self.descriptor.copies) {
            return Err(ObjectStoreError::InvalidConfiguration(
                "Fewer target volumes than required copies",
            ));
        }
        let mut staged = tempfile::tempfile()?;
        let length = std::io::copy(
            &mut payload.take(self.limits().max_object_size_bytes + 1),
            &mut staged,
        )?;
        if length > self.limits().max_object_size_bytes {
            return Err(ObjectStoreError::ObjectTooLarge {
                max_object_size_bytes: self.limits().max_object_size_bytes,
            });
        }
        let mut result = PutResult::AlreadyPresent;
        for volume in &targets {
            staged.seek(SeekFrom::Start(0))?;
            if self.capacity_write(volume, length, || volume.directory.put(&name, &mut staged))?
                == PutResult::Created
            {
                result = PutResult::Created;
            }
            if !volume
                .directory
                .get_to_writer(&name, &mut std::io::sink())?
            {
                return Err(ObjectStoreError::Integrity);
            }
        }
        let hashes: BTreeSet<_> = prepared
            .locator
            .units()
            .iter()
            .map(|(hash, _, _)| *hash)
            .collect();
        let ids: BTreeSet<_> = targets.iter().map(|volume| volume.volume_id).collect();
        let mut state = self
            .reservations
            .lock()
            .map_err(|_| ObjectStoreError::Transport("Volume reservation lock poisoned"))?;
        let mut released = BTreeMap::<VolumeId, u64>::new();
        for row in state.files.values_mut() {
            for (id, units) in &mut row.missing {
                if ids.contains(id) {
                    units.retain(|hash, length| {
                        if hashes.contains(hash) {
                            *released.entry(*id).or_default() += u64::from(*length);
                            false
                        } else {
                            true
                        }
                    });
                }
            }
        }
        for (id, bytes) in released {
            let total = state.reserved_bytes.entry(id).or_default();
            *total = total.saturating_sub(bytes);
        }
        Ok(result)
    }
}

#[cfg(test)]
thread_local! { static CAPACITY_SCANS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn nearly_equal_disks_share_new_files_and_a_freer_disk_still_leads() {
        let tb = 1_000_000_000_000u64;
        let disks: Vec<_> = (0..10)
            .map(|n| (VolumeId::random(), 9 * tb + n * 2_000_000_000))
            .collect();
        let mut first = std::collections::BTreeMap::<VolumeId, u32>::new();
        for _ in 0..1000 {
            *first
                .entry(spread_order(FileId::random(), &disks)[0])
                .or_default() += 1;
        }
        assert_eq!(
            first.len(),
            10,
            "every near-equal disk receives files: {first:?}"
        );
        assert!(first.values().all(|count| *count > 40), "{first:?}");
        let mut uneven = disks.clone();
        uneven[3].1 = 12 * tb;
        for _ in 0..100 {
            assert_eq!(spread_order(FileId::random(), &uneven)[0], uneven[3].0);
        }
    }
    fn fixture() -> Result<(tempfile::TempDir, Vault, VolumeGroupStore)> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        let mut volumes = Vec::new();
        for n in 0..6 {
            let path = root.path().join(format!("disk-{n}"));
            std::fs::create_dir(&path)?;
            let volume = VolumeConfig::new(path);
            crate::sync::volumes::set_volume_capacity_for_testing(&volume.path, Some(1024 * 1024))
                .unwrap();
            volumes.push(volume);
        }
        let config = add_volume_store(
            &vault,
            volumes,
            2,
            cipherfs::core::ObjectNameEncoding::CURRENT,
        )?;
        let group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
        Ok((root, vault, group))
    }
    #[test]
    fn file_batch_does_not_walk_every_volume_for_every_file() -> Result<()> {
        let (_root, vault, group) = fixture()?;
        group.online_volume_ids().map_err(sync_error)?;
        let locator = vault.pack_locator_index()?;
        CAPACITY_SCANS.with(|count| count.set(0));
        for n in 1..=100u8 {
            group
                .prepare_placement(FileId([n; 16]), &[], None, &locator)
                .map_err(sync_error)?;
        }
        let scans = CAPACITY_SCANS.with(|count| count.get());
        assert!(
            scans <= 6,
            "A batch of files repeated {scans} complete capacity walks"
        );
        Ok(())
    }
    #[test]
    fn capacity_snapshot_accounts_for_publications_and_refreshes_external_changes() -> Result<()> {
        let (_root, vault, group) = fixture()?;
        let locator = vault.pack_locator_index()?;
        group.online_volume_ids().map_err(sync_error)?;
        group
            .prepare_placement(FileId([1; 16]), &[], None, &locator)
            .map_err(sync_error)?;
        let payload = vec![81; 512 * 1024];
        let name = ObjectName::Segment {
            device: cipherfs::core::DeviceId([2; 32]),
            seq: 1,
            hash: *blake3::hash(&payload).as_bytes(),
            len: payload.len() as u64,
        };
        group
            .put(&name, &mut payload.as_slice())
            .map_err(sync_error)?;
        let units = [([55; 32], 600 * 1024)];
        assert!(matches!(
            group.prepare_placement(FileId([2; 16]), &units, None, &locator),
            Err(ObjectStoreError::VolumeCapacity { .. })
        ));
        // External disk changes become visible at the next synchronization round.
        for volume in &group.volumes {
            let path = volume.path.join(
                group
                    .layout()
                    .map_err(sync_error)?
                    .path_of(&name.to_string())
                    .ok_or(ObjectStoreError::Integrity)
                    .map_err(sync_error)?,
            );
            std::fs::remove_file(path)?;
        }
        group.online_volume_ids().map_err(sync_error)?;
        let first = group
            .prepare_placement(FileId([2; 16]), &units, None, &locator)
            .map_err(sync_error)?;
        group.online_volume_ids().map_err(sync_error)?;
        let second = group
            .prepare_placement(FileId([3; 16]), &units, None, &locator)
            .map_err(sync_error)?;
        assert!(
            first
                .volume_ids
                .iter()
                .all(|id| !second.volume_ids.contains(id)),
            "Refreshing physical usage discarded outstanding file reservations"
        );
        Ok(())
    }
}

#[cfg(test)]
mod sticky_tests {
    use super::*;

    #[test]
    fn equally_free_disks_take_turns_instead_of_sharing_every_file() {
        let tb = 1_000_000_000_000u64;
        let disks: Vec<_> = (0..10)
            .map(|n| (VolumeId::random(), 9 * tb + n * 2_000_000_000))
            .collect();
        let mut sorted: Vec<_> = disks.iter().map(|(id, _)| *id).collect();
        sorted.sort();
        for rotation in 0..25 {
            let order = sticky_order(&disks, rotation);
            assert_eq!(order.len(), 10);
            assert_eq!(order[0], sorted[rotation % 10]);
            assert_eq!(order, sticky_order(&disks, rotation));
        }
        let mut uneven = disks.clone();
        uneven[3].1 = 20 * tb;
        for rotation in 0..10 {
            let order = sticky_order(&uneven, rotation);
            assert_eq!(order[0], uneven[3].0);
        }
    }
}
