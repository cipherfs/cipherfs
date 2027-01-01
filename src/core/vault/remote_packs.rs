//! Cross-round remote pack buffering and crash-stable final-byte preparations.

use super::staging_space::{Reservation, StagingSpace};
use super::*;
use crate::core::index::{
    LocatorSize, ObjectName, PACKED_UNIT_OVERHEAD_BYTES, PackLocator, StoreId, UnitEncryption,
};
use crate::core::owner::private::PrivateDirectory;
use crate::core::storage::{StatedEncryption, UnitCheck};
use crate::core::wire::metadata_generated::{LocalOpenStagingPack, LocalOpenStagingUnit};
use prost::Message;
use std::collections::{BTreeSet, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::Instant;

const STAGING_FILE_PREFIX: &[u8] = b"staging-pack-file/v1/";
const MAX_OPEN_PACKS: usize = 64;
const MAX_TOTAL_OPEN_PACK_BYTES: u64 = 128 * 1024 * 1024;

pub(super) const MIN_PACK_BYTES: u64 = 4 * 1024 * 1024;
const MAX_UNIT_CIPHERTEXT_BYTES: u64 =
    crate::core::index::MAX_UNIT_PLAINTEXT_BYTES as u64 + PACKED_UNIT_OVERHEAD_BYTES as u64;
const PACK_LENGTH_UPPER_BOUND_BYTES: u64 = MAX_UNIT_CIPHERTEXT_BYTES + MIN_PACK_BYTES;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PackTail {
    Shared,
    File(FileId),
    Repair,
    LocalFile(FileId),
}

pub(super) type OpenPackKey = String;

const READY_PREFIX: &[u8] = b"remote-pack-ready/v1/";
// The store set (and Full flag) whose staging was last settled.
const SETTLED_STORES: &[u8] = b"staging-settled-stores/v1";
// Per configured store: the last full-storage pack offered to it while the
// packs held before it was configured are still being offered.
const BACKFILL_PREFIX: &[u8] = b"store-backfill/v1/";
// Preparations a backfill lets wait at once.
#[cfg(not(test))]
const BACKFILL_OUTSTANDING: usize = 256;
#[cfg(test)]
const BACKFILL_OUTSTANDING: usize = 4;
const BACKFILL_PAGE: usize = 256;
const FULL_PENDING_PREFIX: &[u8] = b"full-storage-pending/v1/";
const FULL_PENDING_INITIALIZED: &[u8] = b"full-storage-pending-index/v1";

#[cfg(feature = "sync")]
fn lost_staged_unit_key(hash: &[u8; 32]) -> Vec<u8> {
    [b"lost-staged-unit/v1/".as_slice(), hash].concat()
}
const PUBLICATION_PREFIX: &[u8] = b"staging-pack-publication/v1/";

/// Bounds of the device-local remote producer, independent of segment windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemotePackOptions {
    /// Target ciphertext bytes in a regular pack.
    pub pack_target_bytes: u64,
    /// Largest ciphertext unit accumulated by the retry and repair producer.
    pub pack_small_unit_max_bytes: u64,
    /// Maximum bytes accumulated before joining a file's final piece.
    pub pack_max_bytes: u64,
    /// Longest idle time of an open producer tail before it is sealed.
    pub pack_flush_max_age_ms: u64,
    /// Quiet time after which index segments below a container's target go to
    /// an immutable store as a small container. Small containers are merged
    /// into full ones later, so a short wait costs no lasting small objects.
    pub index_stub_quiet_ms: u64,
    /// Longest time such segments wait under continuous writes.
    pub index_stub_max_wait_ms: u64,
    /// Quiet time before a small container goes to a cloud folder, whose
    /// provider uploads every file and propagates in minutes anyway.
    pub index_stub_cloud_folder_quiet_ms: u64,
    /// Longest time such segments wait for a cloud folder.
    pub index_stub_cloud_folder_max_wait_ms: u64,
}
impl Default for RemotePackOptions {
    fn default() -> Self {
        Self {
            pack_target_bytes: 6 * 1024 * 1024,
            pack_small_unit_max_bytes: 4 * 1024 * 1024,
            pack_max_bytes: 8 * 1024 * 1024,
            pack_flush_max_age_ms: 3_600_000,
            index_stub_quiet_ms: 10_000,
            index_stub_max_wait_ms: 60_000,
            index_stub_cloud_folder_quiet_ms: 300_000,
            index_stub_cloud_folder_max_wait_ms: 1_800_000,
        }
    }
}
impl RemotePackOptions {
    pub(super) fn validate(&self) -> Result<()> {
        if self.pack_target_bytes == 0
            || self.pack_small_unit_max_bytes < 64 * 1024
            || self.pack_small_unit_max_bytes > self.pack_target_bytes
            || self.pack_target_bytes > self.pack_max_bytes
            || self.pack_max_bytes > 8 * 1024 * 1024
            || self.pack_small_unit_max_bytes > self.pack_max_bytes / 2
            || self.pack_flush_max_age_ms > 86_400_000
            || self.index_stub_quiet_ms > self.index_stub_max_wait_ms
            || self.index_stub_max_wait_ms > 86_400_000
            || self.index_stub_cloud_folder_quiet_ms > self.index_stub_cloud_folder_max_wait_ms
            || self.index_stub_cloud_folder_max_wait_ms > 86_400_000
        {
            return Err(Error::InvalidConfig(
                "Invalid remote pack bounds or age".into(),
            ));
        }
        Ok(())
    }
}

/// Device-local routing for a complete file's packs. Never part of the shared index.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemotePackPlacement {
    /// Logical directory store receiving these bytes.
    pub store_id: StoreId,
    /// Sorted distinct attached member identities.
    pub volume_ids: Vec<StoreId>,
}
impl RemotePackPlacement {
    /// Validate and canonicalize a nonempty set of at most 64 member identities.
    pub fn new(store_id: StoreId, mut volume_ids: Vec<StoreId>) -> Result<Self> {
        volume_ids.sort();
        if volume_ids.is_empty()
            || volume_ids.len() > 64
            || volume_ids.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(Error::InvalidConfig("Invalid remote pack placement".into()));
        }
        Ok(Self {
            store_id,
            volume_ids,
        })
    }
}
impl WireValue for RemotePackPlacement {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if Self::new(self.store_id, self.volume_ids.clone())? != *self {
            return Err(Error::InvalidConfig("Noncanonical remote placement".into()));
        }
        let mut value = self.store_id.0.to_vec();
        for member in &self.volume_ids {
            value.extend_from_slice(&member.0);
        }
        value.encode_wire()
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value = Vec::<u8>::decode_wire(bytes)?;
        if value.len() < 32 || value.len() > 65 * 16 || value.len() % 16 != 0 {
            return Err(Error::Corrupted("Invalid remote placement bytes".into()));
        }
        let store_id = StoreId(crate::core::helpers::try_bytes_into(&value[..16])?);
        let volume_ids = value[16..]
            .chunks_exact(16)
            .map(|chunk| crate::core::helpers::try_bytes_into(chunk).map(StoreId))
            .collect::<Result<Vec<_>>>()?;
        let placement = Self::new(store_id, volume_ids.clone())?;
        if placement.volume_ids != volume_ids {
            return Err(Error::Corrupted(
                "Noncanonical remote placement order".into(),
            ));
        }
        Ok(placement)
    }
}

/// A frozen local slot with durable ciphertext available for exact-name retries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedRemotePack {
    /// Immutable identity and canonical catalogue root.
    pub prepared: PreparedPackSlot,
    /// Complete frozen catalogue.
    pub locator: PackLocator,
    /// Device-local file ownership for a pack formed for one file.
    pub file: Option<FileId>,
}

/// One unit to pack: identity, how it is encrypted, and its ciphertext.
pub(in crate::core) type UnitBytes<'a> = ([u8; 32], UnitEncryption, &'a [u8]);

pub(super) struct OpenPack {
    space: Arc<StagingSpace>,
    tail: PackTail,
    committed_length_bytes: u64,
    directory: Arc<PrivateDirectory>,
    name: String,
    length_bytes: u64,
    units: Vec<crate::core::index::CatalogueUnit>,
    hashes: HashSet<[u8; 32]>,
    /// Size of the locator the units would seal into.
    locator: LocatorSize,
    updated: Instant,
    updated_epoch_ms: u64,
}

/// The locator size of units already held.
fn locator_size(units: &[crate::core::index::CatalogueUnit]) -> LocatorSize {
    let mut size = LocatorSize::for_writer();
    for (_, offset, length, encryption) in units {
        size.add(*offset, *length, *encryption);
    }
    size
}

impl OpenPack {
    fn new(path: &std::path::Path, tail: PackTail, space: Arc<StagingSpace>) -> Result<Self> {
        Self::new_in(Arc::new(spool(path, true)?), tail, space)
    }

    /// A new pack in an already open spool directory. Packs that share a
    /// directory share one handle, so a long write holds one descriptor
    /// however many packs it spans.
    fn new_in(
        directory: Arc<PrivateDirectory>,
        tail: PackTail,
        space: Arc<StagingSpace>,
    ) -> Result<Self> {
        let mut nonce = [0; 16];
        crate::core::crypto::fill_random(&mut nonce)?;
        let name = format!("open-{:032x}.pack", u128::from_be_bytes(nonce));
        drop(directory.create_file(&name)?);
        Ok(OpenPack {
            space,
            tail,
            committed_length_bytes: 0,
            directory,
            name,
            length_bytes: 0,
            units: Vec::new(),
            hashes: HashSet::new(),
            locator: LocatorSize::for_writer(),
            updated: Instant::now(),
            updated_epoch_ms: 0,
        })
    }

    fn publishes_on_seal(&self) -> bool {
        matches!(self.tail, PackTail::Shared | PackTail::File(_))
    }

    fn at_seal_size(&self, options: RemotePackOptions) -> bool {
        self.length_bytes >= options.pack_target_bytes
            || self.locator.is_full(self.length_bytes)
            || matches!(self.tail, PackTail::File(_)) && self.length_bytes >= MIN_PACK_BYTES
    }

    fn remaining_idle_ms(&self, now_ms: u64, options: RemotePackOptions) -> u64 {
        let elapsed_ms = (self.updated.elapsed().as_millis().min(u128::from(u64::MAX)) as u64)
            .max(now_ms.saturating_sub(self.updated_epoch_ms));
        options.pack_flush_max_age_ms.saturating_sub(elapsed_ms)
    }

    fn append_unflushed(
        &mut self,
        hash: [u8; 32],
        encryption: UnitEncryption,
        bytes: &[u8],
    ) -> Result<()> {
        // A pack names each unit at most once (FORMAT 6.8).
        if self.hashes.contains(&hash) {
            return Ok(());
        }
        let mut file = self.directory.open_file(&self.name, false)?;
        file.seek(SeekFrom::Start(self.length_bytes))?;
        file.write_all(bytes)?;
        self.units
            .push((hash, self.length_bytes, bytes.len() as u64, encryption));
        self.locator
            .add(self.length_bytes, bytes.len() as u64, encryption);
        self.hashes.insert(hash);
        self.length_bytes += bytes.len() as u64;
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.directory.open_file(&self.name, false)?.sync_all()?;
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::PackFsync, 1);
        Ok(())
    }

    fn payload(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.directory
            .open_file(&self.name, false)?
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 != self.length_bytes {
            return Err(Error::Corrupted(
                "Open staging payload length differs".into(),
            ));
        }
        Ok(bytes)
    }

    /// Whether these units, after those already held, keep the locator
    /// within every pack bound. Units the pack holds already are skipped.
    fn admits(&self, units: &[UnitBytes<'_>]) -> bool {
        let mut seen = HashSet::new();
        let mut offset = self.length_bytes;
        self.locator.admits_all(
            units
                .iter()
                .filter(|(hash, _, _)| !self.hashes.contains(hash) && seen.insert(*hash))
                .map(|(_, encryption, bytes)| {
                    let unit = (offset, bytes.len() as u64, *encryption);
                    offset += bytes.len() as u64;
                    unit
                }),
        )
    }

    fn append(&mut self, units: &[UnitBytes<'_>]) -> Result<()> {
        let mut additions = HashSet::new();
        let mut ranges = Vec::new();
        let mut payload = Vec::new();
        for (hash, encryption, bytes) in units {
            if !self.hashes.contains(hash) && additions.insert(*hash) {
                let offset = self.length_bytes + payload.len() as u64;
                payload.extend_from_slice(bytes);
                ranges.push((*hash, offset, bytes.len() as u64, *encryption));
            }
        }
        if payload.is_empty() {
            return Ok(());
        }
        let mut file = self.directory.open_file(&self.name, false)?;
        file.seek(SeekFrom::Start(self.length_bytes))?;
        let result = file.write_all(&payload).and_then(|()| file.sync_all());
        if let Err(error) = result {
            file.set_len(self.length_bytes)?;
            file.sync_all()?;
            return Err(error.into());
        }
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::PackFsync, 1);
        self.length_bytes += payload.len() as u64;
        self.hashes.extend(additions);
        for (_, offset, length, encryption) in &ranges {
            self.locator.add(*offset, *length, *encryption);
        }
        self.units.extend(ranges);
        Ok(())
    }

    fn record_append(&self, tx: &WriteTx<'_>) -> Result<()> {
        let old_length = self.committed_length_bytes;
        if old_length == self.length_bytes {
            return Ok(());
        }
        let (owner_kind, file_id) = match self.tail {
            PackTail::Shared => (1, None),
            PackTail::File(file) => (2, Some(file.0.to_vec())),
            PackTail::Repair => (3, None),
            PackTail::LocalFile(file) => (4, Some(file.0.to_vec())),
        };
        if old_length == 0 {
            self.directory.sync()?;
        }
        tx.put_sealed(
            Table::OpenStagingPacks,
            self.name.as_bytes(),
            &LocalOpenStagingPack {
                length_bytes: self.length_bytes,
                owner_kind,
                file_id,
                updated_epoch_ms: self.updated_epoch_ms,
            },
        )?;
        for (hash, offset, length, encryption) in &self.units {
            if *offset >= old_length {
                tx.put_sealed(
                    Table::OpenStagingUnits,
                    &open_unit_key(hash, &self.name),
                    &LocalOpenStagingUnit {
                        offset_bytes: *offset,
                        length_bytes: *length as u32,
                        encryption: Some(crate::core::storage::pack_slots::encryption_to_row(
                            *encryption,
                        )),
                    },
                )?;
            }
        }
        Ok(())
    }

    fn rollback_append(&mut self) -> Result<()> {
        let file = self.directory.open_file(&self.name, false)?;
        file.set_len(self.committed_length_bytes)?;
        file.sync_all()?;
        self.units
            .retain(|(_, offset, _, _)| *offset < self.committed_length_bytes);
        self.hashes = self.units.iter().map(|(hash, _, _, _)| *hash).collect();
        self.locator = locator_size(&self.units);
        self.length_bytes = self.committed_length_bytes;
        self.space.changed();
        Ok(())
    }

    fn append_committed(
        &mut self,
        db: &MetadataStore,
        now_ms: u64,
        units: &[UnitBytes<'_>],
    ) -> Result<()> {
        self.append(units)?;
        if self.length_bytes == self.committed_length_bytes {
            return Ok(());
        }
        let old_update_ms = self.updated_epoch_ms;
        self.updated_epoch_ms = now_ms;
        let result = (|| {
            let tx = db.write()?;
            self.record_append(&tx)?;
            tx.commit()
        })();
        // A commit can report a later durability or audit error. Consult the
        // committed snapshot before ever truncating a file in that case.
        if result.is_err()
            && db
                .read()?
                .get_sealed::<LocalOpenStagingPack>(Table::OpenStagingPacks, self.name.as_bytes())?
                .map_or(0, |pack| pack.length_bytes)
                != self.length_bytes
        {
            self.updated_epoch_ms = old_update_ms;
            self.rollback_append()?;
        } else {
            self.committed_length_bytes = self.length_bytes;
            self.updated = Instant::now();
        }
        result
    }
}

impl Drop for OpenPack {
    fn drop(&mut self) {
        if self.committed_length_bytes == 0 {
            let _ = self.directory.remove(&self.name);
            self.space.changed();
        } else if self.length_bytes != self.committed_length_bytes {
            if let Err(_error) = self.rollback_append() {
                tracing::warn!("An unpublished pack append will be truncated on reopen");
            }
        }
    }
}

/// Ciphertext received from one writer. Until the body transaction commits,
/// all of its files belong to the writer and are removed if it is dropped.
pub(super) struct WritePackBuilder {
    path: PathBuf,
    space: Arc<StagingSpace>,
    wait: bool,
    staging_deadline: Option<Instant>,
    buffered_reservations: Vec<Reservation>,
    options: RemotePackOptions,
    packs: Vec<OpenPack>,
    buffered: Vec<([u8; 32], UnitEncryption, Vec<u8>)>,
    buffer_small: bool,
    last_unit_bytes: u64,
    /// Units this write has packed: a repeated unit is packed once, since a
    /// pack names each unit at most once (FORMAT 6.8).
    added: HashSet<[u8; 32]>,
}

impl WritePackBuilder {
    pub(super) fn new(
        path: PathBuf,
        space: Arc<StagingSpace>,
        options: RemotePackOptions,
        wait: bool,
    ) -> Self {
        Self {
            path,
            space,
            wait,
            staging_deadline: None,
            buffered_reservations: Vec::new(),
            options,
            packs: Vec::new(),
            buffered: Vec::new(),
            buffer_small: false,
            last_unit_bytes: 0,
            added: HashSet::new(),
        }
    }

    /// The staging budget this writer reserves from.
    pub(super) fn space(&self) -> &Arc<StagingSpace> {
        &self.space
    }

    pub(super) fn buffer_small_body(&mut self) {
        self.buffer_small = true;
    }

    pub(super) fn set_staging_deadline(&mut self, deadline: Instant) {
        self.staging_deadline = Some(deadline);
    }

    pub(super) fn end_timed_staging_wait(&mut self) {
        if self.staging_deadline.take().is_some() {
            self.wait = false;
        }
    }

    pub(super) fn add(
        &mut self,
        hash: [u8; 32],
        encryption: UnitEncryption,
        ciphertext: Vec<u8>,
    ) -> Result<()> {
        if !self.added.insert(hash) {
            return Ok(());
        }
        let reservation =
            self.space
                .reserve_until(ciphertext.len() as u64, self.wait, self.staging_deadline)?;
        if self.buffer_small {
            self.buffered.push((hash, encryption, ciphertext));
            self.buffered_reservations.push(reservation);
            return Ok(());
        }
        self.append_streamed(hash, encryption, &ciphertext)
    }

    fn append_streamed(
        &mut self,
        hash: [u8; 32],
        encryption: UnitEncryption,
        ciphertext: &[u8],
    ) -> Result<()> {
        let len = ciphertext.len() as u64;
        if self.packs.last().is_none_or(|pack| {
            !pack.locator.admits(pack.length_bytes, len, encryption)
                || starts_next_piece(self.options, pack.length_bytes, self.last_unit_bytes, len)
        }) {
            let pack = match self.packs.last() {
                Some(last) => {
                    OpenPack::new_in(last.directory.clone(), PackTail::Repair, self.space.clone())?
                }
                None => OpenPack::new(&self.path, PackTail::Repair, self.space.clone())?,
            };
            self.packs.push(pack);
        }
        self.packs
            .last_mut()
            .ok_or(Error::Aborted)?
            .append_unflushed(hash, encryption, ciphertext)?;
        self.last_unit_bytes = len;
        Ok(())
    }

    /// Seal this write's packs (FORMAT 6.8, writer rule). `needed` is every
    /// unit the version names. When this write packs all of them, they fit
    /// one pack and their actual ciphertext is under 4 MiB, a shared file
    /// joins a `Shared` tail pack, appending to an open one that has room or
    /// starting one; a local-only file keeps its `LocalFile` tail. Otherwise
    /// the file keeps its own packs, and a last piece under 4 MiB rejoins the
    /// one before it when that pack admits it.
    pub(super) fn prepare(
        mut self,
        inner: &VaultInner,
        file: FileId,
        needed: &HashSet<[u8; 32]>,
        local: bool,
    ) -> Result<WritePackBatch> {
        // Whether every unit the version names is in this write's packs,
        // judged by unique identities: a repeated unit is packed once, and a
        // unit referenced where it already lies keeps the file out of the
        // shared tail.
        let packed: HashSet<[u8; 32]> = self
            .buffered
            .iter()
            .map(|(hash, _, _)| *hash)
            .chain(
                self.packs
                    .iter()
                    .flat_map(|pack| pack.units.iter().map(|(hash, _, _, _)| *hash)),
            )
            .collect();
        let complete = !local && needed.is_subset(&packed);
        let buffered_bytes = self
            .buffered
            .iter()
            .map(|(_, _, bytes)| bytes.len() as u64)
            .sum::<u64>();
        let buffered: Vec<UnitBytes<'_>> = self
            .buffered
            .iter()
            .map(|(hash, encryption, bytes)| (*hash, *encryption, bytes.as_slice()))
            .collect();
        let fits_one_pack = fresh_pack_admits(&buffered);
        drop(buffered);
        if buffered_bytes >= MIN_PACK_BYTES || !fits_one_pack {
            for (hash, encryption, bytes) in std::mem::take(&mut self.buffered) {
                self.append_streamed(hash, encryption, &bytes)?;
            }
        }
        let now_ms = inner.clock.now_ms();
        let file_tail = if local {
            PackTail::LocalFile(file)
        } else {
            PackTail::File(file)
        };
        if !self.buffered.is_empty() {
            let tail = if complete {
                PackTail::Shared
            } else {
                file_tail
            };
            let units: Vec<_> = self
                .buffered
                .iter()
                .map(|(hash, encryption, bytes)| (*hash, *encryption, bytes.as_slice()))
                .collect();
            return WritePackBatch::with_small_body(inner, &self.path, now_ms, tail, &units);
        }
        if self.packs.len() > 1
            && self
                .packs
                .last()
                .is_some_and(|pack| pack.length_bytes < MIN_PACK_BYTES)
            && self.packs.last().is_some_and(|last| {
                let previous = &self.packs[self.packs.len() - 2];
                previous.locator.admits_all(last.units.iter().map(
                    |(_, offset, length, encryption)| {
                        (previous.length_bytes + offset, *length, *encryption)
                    },
                ))
            })
        {
            let last = self.packs.pop().ok_or(Error::Aborted)?;
            let payload = last.payload()?;
            let _reservation = self
                .space
                .recycle(last.length_bytes, || last.directory.remove(&last.name))?;
            let previous = self.packs.last_mut().ok_or(Error::Aborted)?;
            for (hash, offset, length, encryption) in &last.units {
                previous.append_unflushed(
                    *hash,
                    *encryption,
                    &payload[*offset as usize..(*offset + *length) as usize],
                )?;
            }
        }
        if self.packs.len() == 1 {
            let pack = &self.packs[0];
            let payload = if pack.length_bytes < MIN_PACK_BYTES {
                pack.payload()?
            } else {
                Vec::new()
            };
            let units: Vec<_> = pack
                .units
                .iter()
                .filter(|_| !payload.is_empty())
                .map(|(hash, offset, length, encryption)| {
                    (
                        *hash,
                        *encryption,
                        &payload[*offset as usize..(*offset + *length) as usize],
                    )
                })
                .collect();
            // A streamed body whose actual ciphertext came to under 4 MiB
            // (an unknown length, or units that compressed) is read back
            // once and joins a shared tail like a buffered one.
            let tail = if complete && fresh_pack_admits(&units) {
                Some(PackTail::Shared)
            } else {
                WritePackBatch::small_tail(inner, file_tail, &units).map(|_| file_tail)
            };
            if let Some(tail) = tail.filter(|_| pack.length_bytes < MIN_PACK_BYTES) {
                let _reservation = self
                    .space
                    .recycle(pack.length_bytes, || pack.directory.remove(&pack.name))?;
                return WritePackBatch::with_small_body(inner, &self.path, now_ms, tail, &units);
            }
        }
        for pack in &mut self.packs {
            pack.updated_epoch_ms = now_ms;
            pack.tail = file_tail;
            pack.flush()?;
        }
        Ok(WritePackBatch { packs: self.packs })
    }
}

/// Whether these units fit one new pack's locator bounds.
fn fresh_pack_admits(units: &[UnitBytes<'_>]) -> bool {
    let mut seen = HashSet::new();
    let mut offset = 0;
    LocatorSize::for_writer().admits_all(
        units
            .iter()
            .filter(|(hash, _, _)| seen.insert(*hash))
            .map(|(_, encryption, bytes)| {
                let unit = (offset, bytes.len() as u64, *encryption);
                offset += bytes.len() as u64;
                unit
            }),
    )
}

fn starts_next_piece(
    options: RemotePackOptions,
    size: u64,
    previous_unit: u64,
    next_unit: u64,
) -> bool {
    size > 0
        && (previous_unit > MIN_PACK_BYTES
            || size >= options.pack_target_bytes.max(MIN_PACK_BYTES)
            || next_unit > MIN_PACK_BYTES
            || size + next_unit > options.pack_max_bytes.max(MIN_PACK_BYTES))
}

pub(super) struct WritePackBatch {
    packs: Vec<OpenPack>,
}

impl WritePackBatch {
    pub(super) fn from_cached(
        inner: &VaultInner,
        file: FileId,
        version_units: &[UnitRef],
        local: bool,
        units: &[UnitRef],
    ) -> Result<Self> {
        let mut builder = WritePackBuilder::new(
            inner.owner_lease()?.vault_path().to_owned(),
            inner.staging_space.clone(),
            inner.write_options.remote_packs,
            false,
        );
        // Only a hint to buffer: the bound overstates compressed copies,
        // and the sealed pack is judged by its actual ciphertext.
        if units.iter().map(UnitRef::stored_len_bound).sum::<u64>() < MIN_PACK_BYTES {
            builder.buffer_small_body();
        }
        let keys = inner.subtree_unit_keys(crate::core::index::SubtreeId::ROOT)?;
        for unit in units {
            let bytes = inner
                .cas
                .get_staged_write_chunk(&unit.id)?
                .ok_or(Error::ContentUnavailable)?;
            // Staged ciphertext does not record its epoch: opening it finds
            // the epoch and checks the bytes in one step.
            let encryption = keys.encryption_of(&unit.id, &bytes)?;
            builder.add(unit.id, encryption, bytes)?;
        }
        let needed = version_units.iter().map(|unit| unit.id).collect();
        builder.prepare(inner, file, &needed, local)
    }

    fn small_tail<'a>(
        inner: &'a VaultInner,
        tail: PackTail,
        units: &[UnitBytes<'_>],
    ) -> Option<&'a OpenPack> {
        let size = units
            .iter()
            .map(|(_, _, bytes)| bytes.len() as u64)
            .sum::<u64>();
        inner.appendable_pack_key(tail).and_then(|name| {
            inner.remote_packs.get(&name).filter(|pack| {
                pack.length_bytes + size <= inner.write_options.remote_packs.pack_max_bytes
                    && pack.admits(units)
            })
        })
    }

    fn with_small_body(
        inner: &VaultInner,
        path: &std::path::Path,
        now_ms: u64,
        tail: PackTail,
        units: &[UnitBytes<'_>],
    ) -> Result<Self> {
        // The caller promotes or rolls back these writes under the vault lock.
        // Keep the committed tail in place until its replacement is ready.
        if !fresh_pack_admits(units) {
            return Err(Error::InvalidConfig(
                "A small body exceeds what one pack may hold".into(),
            ));
        }
        let existing = Self::small_tail(inner, tail, units);
        let mut pack = if let Some(old) = existing {
            OpenPack {
                space: inner.staging_space.clone(),
                tail,
                committed_length_bytes: old.committed_length_bytes,
                directory: Arc::new(spool(path, false)?),
                name: old.name.clone(),
                length_bytes: old.length_bytes,
                units: old.units.clone(),
                hashes: old.hashes.clone(),
                locator: old.locator.clone(),
                updated: old.updated,
                updated_epoch_ms: now_ms,
            }
        } else {
            OpenPack::new(path, tail, inner.staging_space.clone())?
        };
        pack.updated_epoch_ms = now_ms;
        pack.append(units)?;
        Ok(Self { packs: vec![pack] })
    }

    pub(super) fn commit_materialized(
        self,
        inner: &mut VaultInner,
        records: Vec<IndexRecord>,
    ) -> Result<()> {
        self.commit_references(inner, records, false).map(drop)
    }

    pub(super) fn commit_references(
        self,
        inner: &mut VaultInner,
        records: Vec<IndexRecord>,
        scheduled: bool,
    ) -> Result<apply::AcceptEffects> {
        let mut published = false;
        let mut record = |tx: &WriteTx<'_>| self.record(tx);
        let preparation = CommitPreparation::AtomicLocal(&mut record);
        let epoch = inner.current_epoch;
        let result = if scheduled {
            inner.queue_with_preparation(
                records,
                epoch,
                &[],
                || published = true,
                preparation,
                false,
            )
        } else {
            inner.commit_with_preparation(
                records,
                None,
                epoch,
                &[],
                || published = true,
                preparation,
            )
        };
        self.finish(inner, published)?;
        if scheduled && result.is_ok() {
            inner.publisher_signal.request();
        }
        result
    }

    pub(super) fn prepare_many(
        inner: &VaultInner,
        path: &std::path::Path,
        items: Vec<(WritePackBuilder, FileId, HashSet<[u8; 32]>)>,
    ) -> Result<Self> {
        let now_ms = inner.clock.now_ms();
        let max_bytes = inner.write_options.remote_packs.pack_max_bytes;
        let directory = Arc::new(spool(path, true)?);
        let mut packs: Vec<OpenPack> = Vec::new();
        let mut existing_shared = inner
            .appendable_pack_key(PackTail::Shared)
            .and_then(|name| inner.remote_packs.get(&name));
        let mut shared_pack: Option<OpenPack> = None;
        let mut shared_pending: Vec<([u8; 32], UnitEncryption, Vec<u8>)> = Vec::new();
        let mut shared_reservations: Vec<Reservation> = Vec::new();
        let mut pending_hashes: HashSet<[u8; 32]> = HashSet::new();
        let mut pending_locator = LocatorSize::for_writer();
        let mut pending_length_bytes: u64 = 0;

        let flush_shared = |shared_pack: &mut Option<OpenPack>,
                            shared_pending: &mut Vec<([u8; 32], UnitEncryption, Vec<u8>)>,
                            shared_reservations: &mut Vec<Reservation>,
                            pending_hashes: &mut HashSet<[u8; 32]>,
                            pending_locator: &mut LocatorSize,
                            pending_length_bytes: &mut u64,
                            packs: &mut Vec<OpenPack>|
         -> Result<()> {
            if shared_pending.is_empty() {
                return Ok(());
            }
            let mut pack = match shared_pack.take() {
                Some(pack) => pack,
                None => OpenPack::new_in(
                    Arc::clone(&directory),
                    PackTail::Shared,
                    inner.staging_space.clone(),
                )?,
            };
            pack.updated_epoch_ms = now_ms;
            let units: Vec<UnitBytes<'_>> = shared_pending
                .iter()
                .map(|(hash, encryption, bytes)| (*hash, *encryption, bytes.as_slice()))
                .collect();
            pack.append(&units)?;
            packs.push(pack);
            shared_pending.clear();
            shared_reservations.clear();
            pending_hashes.clear();
            *pending_locator = LocatorSize::for_writer();
            *pending_length_bytes = 0;
            Ok(())
        };

        for (mut builder, file, needed) in items {
            let packed: HashSet<[u8; 32]> = builder
                .buffered
                .iter()
                .map(|(hash, _, _)| *hash)
                .chain(
                    builder
                        .packs
                        .iter()
                        .flat_map(|pack| pack.units.iter().map(|(hash, _, _, _)| *hash)),
                )
                .collect();
            let complete = needed.is_subset(&packed);
            let buffered_bytes: u64 = builder
                .buffered
                .iter()
                .map(|(_, _, bytes)| bytes.len() as u64)
                .sum();
            let fits_one_pack = {
                let units: Vec<UnitBytes<'_>> = builder
                    .buffered
                    .iter()
                    .map(|(hash, encryption, bytes)| (*hash, *encryption, bytes.as_slice()))
                    .collect();
                fresh_pack_admits(&units)
            };
            if !complete
                || builder.buffered.is_empty()
                || buffered_bytes >= MIN_PACK_BYTES
                || !fits_one_pack
            {
                let single = builder.prepare(inner, file, &needed, false)?;
                packs.extend(single.packs);
                continue;
            }
            if shared_pack.is_none()
                && shared_pending.is_empty()
                && let Some(old) = existing_shared.take()
            {
                let units: Vec<UnitBytes<'_>> = builder
                    .buffered
                    .iter()
                    .map(|(hash, encryption, bytes)| (*hash, *encryption, bytes.as_slice()))
                    .collect();
                if old.length_bytes + buffered_bytes <= max_bytes && old.admits(&units) {
                    let cloned = OpenPack {
                        space: inner.staging_space.clone(),
                        tail: PackTail::Shared,
                        committed_length_bytes: old.committed_length_bytes,
                        directory: Arc::clone(&directory),
                        name: old.name.clone(),
                        length_bytes: old.length_bytes,
                        units: old.units.clone(),
                        hashes: old.hashes.clone(),
                        locator: old.locator.clone(),
                        updated: old.updated,
                        updated_epoch_ms: now_ms,
                    };
                    pending_hashes.clone_from(&cloned.hashes);
                    pending_locator = cloned.locator.clone();
                    pending_length_bytes = cloned.length_bytes;
                    shared_pack = Some(cloned);
                }
            }
            let can_fit = {
                let mut offset = pending_length_bytes;
                let mut new_bytes = 0u64;
                let mut seen = HashSet::new();
                let mut to_check = Vec::new();
                for (hash, encryption, bytes) in &builder.buffered {
                    if !pending_hashes.contains(hash) && seen.insert(*hash) {
                        let len = bytes.len() as u64;
                        to_check.push((offset, len, *encryption));
                        offset += len;
                        new_bytes += len;
                    }
                }
                pending_length_bytes + new_bytes <= max_bytes
                    && pending_locator.admits_all(to_check.into_iter())
            };
            if !can_fit {
                flush_shared(
                    &mut shared_pack,
                    &mut shared_pending,
                    &mut shared_reservations,
                    &mut pending_hashes,
                    &mut pending_locator,
                    &mut pending_length_bytes,
                    &mut packs,
                )?;
            }
            for (hash, encryption, bytes) in std::mem::take(&mut builder.buffered) {
                if pending_hashes.insert(hash) {
                    let len = bytes.len() as u64;
                    pending_locator.add(pending_length_bytes, len, encryption);
                    pending_length_bytes += len;
                    shared_pending.push((hash, encryption, bytes));
                }
            }
            shared_reservations.append(&mut builder.buffered_reservations);
        }
        flush_shared(
            &mut shared_pack,
            &mut shared_pending,
            &mut shared_reservations,
            &mut pending_hashes,
            &mut pending_locator,
            &mut pending_length_bytes,
            &mut packs,
        )?;
        Ok(Self { packs })
    }

    pub(super) fn record(&self, tx: &WriteTx<'_>) -> Result<()> {
        for pack in &self.packs {
            pack.record_append(tx)?;
        }
        Ok(())
    }

    pub(super) fn finish(self, inner: &mut VaultInner, published: bool) -> Result<()> {
        let mut wake_publisher = false;
        for mut pack in self.packs {
            let committed = published
                || inner
                    .db
                    .read()?
                    .get_sealed::<LocalOpenStagingPack>(
                        Table::OpenStagingPacks,
                        pack.name.as_bytes(),
                    )?
                    .is_some_and(|row| row.length_bytes == pack.length_bytes);
            if committed {
                pack.committed_length_bytes = pack.length_bytes;
                pack.updated = Instant::now();
                wake_publisher |= pack.publishes_on_seal();
                inner.remote_packs.insert(pack.name.clone(), pack);
            } else if pack.committed_length_bytes != 0 {
                pack.rollback_append()?;
            }
        }
        if wake_publisher {
            inner.publisher_signal.request();
        }
        Ok(())
    }
}

fn open_unit_key(hash: &[u8; 32], name: &str) -> Vec<u8> {
    [hash.as_slice(), name.as_bytes()].concat()
}

impl WireValue for LocalOpenStagingPack {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        crate::core::wire::validate_message_profile("LocalOpenStagingPack", bytes)?;
        crate::core::wire::decode_message(bytes)
    }
}

impl WireValue for LocalOpenStagingUnit {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        crate::core::wire::validate_message_profile("LocalOpenStagingUnit", bytes)?;
        crate::core::wire::decode_message(bytes)
    }
}

/// Accept bytes for a pack only when they open as the named unit; the
/// encryption found is what the locator records.
fn validate_remote_unit(
    keys: &super::UnitKeys,
    hash: &[u8; 32],
    bytes: &[u8],
) -> Result<UnitEncryption> {
    if bytes.len() <= PACKED_UNIT_OVERHEAD_BYTES as usize
        || bytes.len() as u64 > MAX_UNIT_CIPHERTEXT_BYTES
    {
        return Err(Error::InvalidConfig(
            "Invalid remote pack unit bytes".into(),
        ));
    }
    keys.encryption_of(hash, bytes)
        .map_err(|_| Error::InvalidConfig("Invalid remote pack unit bytes".into()))
}

pub(super) struct Catalogue(pub(super) PackLocator);
impl WireValue for Catalogue {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let owner = self
            .0
            .pack
            .pack_id()
            .ok_or_else(|| Error::Corrupted("Prepared catalogue pack identity is missing".into()))?
            .owner();
        let proto = crate::core::wire::index::locator_to_proto(&self.0)?.encode_to_vec();
        let mut out = Vec::with_capacity(32 + proto.len());
        out.extend_from_slice(&owner.0);
        out.extend_from_slice(&proto);
        Ok(out)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let (owner_bytes, rest) = bytes.split_first_chunk::<32>().ok_or_else(|| {
            Error::Corrupted("Prepared catalogue owner prefix is truncated".into())
        })?;
        let owner = DeviceId(*owner_bytes);
        Ok(Self(crate::core::wire::index::locator_from_proto(
            &crate::core::wire::decode_message(rest)?,
            owner,
        )?))
    }
}

/// Visit every durable preparation, including those outside the upload page.
pub(super) fn visit_prepared_locators(
    tx: &impl TxRead,
    mut visit: impl FnMut(PackLocator),
) -> Result<()> {
    let end = [READY_PREFIX, &[255; 9]].concat();
    tx.visit_sealed::<Catalogue>(Table::Settings, READY_PREFIX, Some(&end), |key, value| {
        if key.len() != READY_PREFIX.len() + 8 {
            return Err(Error::Corrupted("Remote preparation key differs".into()));
        }
        visit(value.0);
        Ok(())
    })
}

fn backfill_key(store: &StoreId) -> Vec<u8> {
    [BACKFILL_PREFIX, &store.0].concat()
}

/// A newly configured store is offered every pack full storage holds,
/// starting before the first one.
pub(super) fn start_store_backfill(tx: &WriteTx<'_>, store: &StoreId) -> Result<()> {
    tx.put_sealed(Table::Settings, &backfill_key(store), &Vec::<u8>::new())
}

pub(super) fn end_store_backfill(tx: &WriteTx<'_>, store: &StoreId) -> Result<()> {
    tx.remove_raw(Table::Settings, &backfill_key(store))
}

/// Whether the packs held before `store` was configured are still being
/// offered to it.
pub(super) fn store_backfill_pending(tx: &impl TxRead, store: &StoreId) -> Result<bool> {
    Ok(tx.get_raw(Table::Settings, &backfill_key(store))?.is_some())
}

fn ready_key(slot: u64) -> Vec<u8> {
    [READY_PREFIX, &slot.to_be_bytes()].concat()
}

fn full_pending_key(slot: u64) -> Vec<u8> {
    [FULL_PENDING_PREFIX, &slot.to_be_bytes()].concat()
}

fn staging_file_key(slot: u64) -> Vec<u8> {
    [STAGING_FILE_PREFIX, &slot.to_be_bytes()].concat()
}

fn publication_key(slot: u64) -> Vec<u8> {
    [PUBLICATION_PREFIX, &slot.to_be_bytes()].concat()
}
fn spool_name(slot: u64) -> String {
    format!("{slot:016x}.pack")
}
fn spool_slot(name: &str) -> Option<u64> {
    let slot = name.strip_suffix(".pack")?;
    if slot.len() != 16
        || !slot
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u64::from_str_radix(slot, 16).ok()
}
fn spool(path: &std::path::Path, create: bool) -> Result<PrivateDirectory> {
    let root = PrivateDirectory::vault(path)?;
    let directory = root.child("staging", create)?;
    if create {
        root.sync()?;
    }
    Ok(directory)
}

pub(super) fn open_staged_spool(
    path: &std::path::Path,
    identity: crate::core::PackId,
) -> Result<std::fs::File> {
    spool(path, false)?.open_file(&spool_name(identity.slot()), false)
}

pub(super) struct LocatedReader {
    root: PrivateDirectory,
    db: crate::core::storage::metadata_store::WeakReader,
    owner: DeviceId,
    cache: super::cache_storage::CacheStorage,
    space: Arc<StagingSpace>,
}

impl LocatedReader {
    pub(super) fn new(
        path: &std::path::Path,
        db: crate::core::storage::metadata_store::WeakReader,
        owner: DeviceId,
        space: Arc<StagingSpace>,
    ) -> Result<Self> {
        Ok(Self {
            root: PrivateDirectory::vault(path)?,
            db,
            owner,
            space,
            cache: super::cache_storage::CacheStorage::new(owner),
        })
    }

    fn staging_directory(&self) -> Result<Option<PrivateDirectory>> {
        match self.root.child("staging", false) {
            Ok(directory) => Ok(Some(directory)),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Move one received copy into the cache range of a pack that encrypts
    /// the unit the same way, when one is known.
    fn install_received(
        &self,
        tx: &impl TxRead,
        directory: &PrivateDirectory,
        hash: &[u8; 32],
        encryption: crate::core::index::UnitEncryption,
        bytes: &[u8],
    ) -> Result<()> {
        if self
            .cache
            .store_unit(&self.root, tx, hash, encryption, bytes)?
            == Some(true)
        {
            super::incoming_units::remove_copy(
                tx.crypto(),
                directory,
                &self.space,
                hash,
                encryption,
            )?;
        }
        Ok(())
    }

    fn move_received_hashes(
        &self,
        directory: &PrivateDirectory,
        hashes: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<()> {
        self.db.with_read_tx(|tx| {
            for hash in hashes {
                let keys = tx.crypto();
                let moved =
                    super::incoming_units::copies(keys, directory, &hash).and_then(|copies| {
                        for encryption in copies {
                            if let Some(bytes) = super::incoming_units::read_copy(
                                keys, directory, &hash, encryption,
                            )? {
                                self.install_received(tx, directory, &hash, encryption, &bytes)?;
                            }
                        }
                        Ok(())
                    });
                if let Err(error) = moved {
                    tracing::debug!(%error, "Received unit still awaits its cache range");
                }
            }
            Ok(())
        })
    }

    fn open_locations(
        tx: &crate::core::storage::metadata_store::ReadTx<'_>,
        hash: &[u8; 32],
        rule: crate::core::storage::metadata_store::LocationRule,
    ) -> Result<Vec<(String, u64, u64)>> {
        let mut locations = Vec::new();
        let end = [hash.as_slice(), &[255]].concat();
        tx.visit_sealed::<LocalOpenStagingUnit>(
            Table::OpenStagingUnits,
            hash,
            Some(&end),
            |key, unit| {
                let name = key
                    .get(32..)
                    .and_then(|name| std::str::from_utf8(name).ok())
                    .filter(|name| open_pack_name(name))
                    .ok_or_else(|| Error::Corrupted("Invalid staging unit filename".into()))?;
                let pack = tx
                    .get_sealed::<LocalOpenStagingPack>(Table::OpenStagingPacks, name.as_bytes())?
                    .ok_or_else(|| {
                        Error::Corrupted("Open staging unit has no committed pack".into())
                    })?;
                if pack.owner_kind == 4
                    && rule != crate::core::storage::metadata_store::LocationRule::All
                {
                    let file = pack.file_id.as_deref().ok_or_else(|| {
                        Error::Corrupted("Private staging pack has no file identity".into())
                    })?;
                    let _: [u8; 16] = crate::core::helpers::try_bytes_into(file)?;
                    if !tx.has_local_unit_protection(hash)?
                        && !crate::core::storage::reference_store::has_shared_unit_reference(
                            tx, hash,
                        )?
                    {
                        return Ok(());
                    }
                }
                let length = u64::from(unit.length_bytes);
                if unit
                    .offset_bytes
                    .checked_add(length)
                    .is_none_or(|end| end > pack.length_bytes)
                {
                    return Err(Error::Corrupted(
                        "Staging unit exceeds committed bytes".into(),
                    ));
                }
                locations.push((name.to_owned(), unit.offset_bytes, length));
                Ok(())
            },
        )?;
        Ok(locations)
    }

    /// The committed range of a staging file. A probe checks that the file
    /// holds the range and returns no bytes.
    fn read_extent(
        directory: &PrivateDirectory,
        name: &str,
        offset: u64,
        length: u64,
        probe: bool,
    ) -> Result<Option<Vec<u8>>> {
        if !(u64::from(PACKED_UNIT_OVERHEAD_BYTES) + 1..=MAX_UNIT_CIPHERTEXT_BYTES)
            .contains(&length)
        {
            return Err(Error::Corrupted("Invalid staged ciphertext length".into()));
        }
        let mut file = match directory.open_file(name, false) {
            Ok(file) => file,
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let file_length = file.metadata()?.len();
        if offset
            .checked_add(length)
            .is_none_or(|end| end > file_length)
        {
            return Err(Error::Corrupted(
                "Staging file does not contain the committed range".into(),
            ));
        }
        if probe {
            return Ok(Some(Vec::new()));
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = vec![0; length as usize];
        file.read_exact(&mut bytes)?;
        Ok(Some(bytes))
    }

    fn read_during_rename(
        directory: &PrivateDirectory,
        offset: u64,
        length: u64,
        probe: bool,
        matches: impl Fn(u64, &str) -> bool,
    ) -> Result<Option<Vec<u8>>> {
        for entry in std::fs::read_dir(directory.path())? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if sealing_pack_name(name).is_some_and(|(slot, stem)| matches(slot, stem))
                && let Some(bytes) = Self::read_extent(directory, name, offset, length, probe)?
            {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    /// Slots of sealed packs present in staging, final or still being renamed.
    fn staged_slots(directory: &PrivateDirectory) -> Result<BTreeSet<u64>> {
        let mut slots = BTreeSet::new();
        for entry in std::fs::read_dir(directory.path())? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Some((slot, _)) = sealing_pack_name(name) {
                slots.insert(slot);
            } else if let Some(slot) = spool_slot(name) {
                slots.insert(slot);
            }
        }
        Ok(slots)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_unit(
        &self,
        tx: &crate::core::storage::metadata_store::ReadTx<'_>,
        directory: &PrivateDirectory,
        hash: &[u8; 32],
        open_file_missing: &mut bool,
        rule: crate::core::storage::metadata_store::LocationRule,
        probe: bool,
        check: &mut UnitCheck<'_>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        use crate::core::storage::metadata_store::unit_locations_in;
        // An open pack is this device's own write; its copy states no
        // encryption, so the check opens it under every epoch held.
        for (name, offset, length) in Self::open_locations(tx, hash, rule)? {
            let mut present = false;
            if let Some(bytes) = Self::read_extent(directory, &name, offset, length, probe)? {
                present = true;
                if let Some(found) = offer(None, bytes, probe, check) {
                    return Ok(Some(found));
                }
            }
            if let Some(bytes) =
                Self::read_during_rename(directory, offset, length, probe, |_, original| {
                    original == name
                })?
            {
                present = true;
                if let Some(found) = offer(None, bytes, probe, check) {
                    return Ok(Some(found));
                }
            }
            if !present {
                *open_file_missing = true;
            }
        }
        for location in unit_locations_in(tx, hash, rule)? {
            let Some(pack) = location
                .pack
                .pack_id()
                .filter(|pack| pack.owner() == self.owner)
            else {
                continue;
            };
            if let Some(bytes) = Self::read_extent(
                directory,
                &spool_name(pack.slot()),
                location.offset_bytes,
                location.length_bytes,
                probe,
            )? && let Some(found) = offer(Some(location.encryption), bytes, probe, check)
            {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// A sealed local pack may have its frozen catalogue before the shared
    /// locator is published. Its staged range is already readable. Only
    /// packs whose bytes are still in staging can answer, so look up their
    /// preparations rather than every preparation the vault keeps. Each
    /// lookup decrypts every staged catalogue, so readers try it last.
    fn read_prepared_unit(
        tx: &crate::core::storage::metadata_store::ReadTx<'_>,
        directory: &PrivateDirectory,
        owner: DeviceId,
        hash: &[u8; 32],
        probe: bool,
        check: &mut UnitCheck<'_>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        let mut prepared = Vec::new();
        for slot in Self::staged_slots(directory)? {
            let Some(Catalogue(locator)) =
                tx.get_sealed::<Catalogue>(Table::Settings, &ready_key(slot))?
            else {
                continue;
            };
            if locator
                .pack
                .pack_id()
                .is_none_or(|pack| pack.owner() != owner || pack.slot() != slot)
            {
                continue;
            }
            for group in &locator.groups {
                for (unit, offset, length) in &group.units {
                    if unit == hash {
                        prepared.push((slot, group.encryption(), *offset, *length));
                    }
                }
            }
        }
        for (slot, encryption, offset, length) in prepared {
            let final_name = spool_name(slot);
            if let Some(bytes) = Self::read_extent(directory, &final_name, offset, length, probe)? {
                if let Some(found) = offer(Some(encryption), bytes, probe, check) {
                    return Ok(Some(found));
                }
                continue;
            }
            if let Some(bytes) =
                Self::read_during_rename(directory, offset, length, probe, |pending_slot, _| {
                    pending_slot == slot
                })?
            {
                if let Some(found) = offer(Some(encryption), bytes, probe, check) {
                    return Ok(Some(found));
                }
                continue;
            }
            if let Some(bytes) = Self::read_extent(directory, &final_name, offset, length, probe)?
                && let Some(found) = offer(Some(encryption), bytes, probe, check)
            {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
}

impl LocatedReader {
    /// Offer every held copy of `hash` to `check`, own staged copies first,
    /// then received copies, cached ranges, full storage and prepared packs,
    /// and return the first it accepts.
    fn read_located(
        &self,
        hash: &[u8],
        include_staging: bool,
        record_access: bool,
        rule: crate::core::storage::metadata_store::LocationRule,
        check: &mut UnitCheck<'_>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        let hash = crate::core::helpers::try_bytes_into(hash)?;
        if let Some(found) = self.read_staged(&hash, include_staging, rule, false, check)? {
            return Ok(Some(found));
        }
        if let Some(directory) = self.staging_directory()? {
            let copies = self
                .db
                .with_crypto(|keys| super::incoming_units::copies(keys, &directory, &hash))?;
            for encryption in copies {
                let Some(bytes) = self.db.with_crypto(|keys| {
                    super::incoming_units::read_copy(keys, &directory, &hash, encryption)
                })?
                else {
                    continue;
                };
                let Some(found) = offer(Some(encryption), bytes, false, check) else {
                    continue;
                };
                if record_access
                    && let Err(error) = self.db.with_read_tx(|tx| {
                        self.install_received(tx, &directory, &hash, encryption, &found.1)
                    })
                {
                    tracing::debug!(%error, "Received unit still awaits its cache range");
                }
                return Ok(Some(found));
            }
        }
        let located = self.db.with_read_tx(|tx| {
            if let Some(found) =
                self.cache
                    .read_unit(&self.root, tx, &hash, record_access, rule, check)?
            {
                return Ok(Some(found));
            }
            super::full_storage::read_unit(tx, &hash, rule, check)
        })?;
        if located.is_some() || !include_staging {
            return Ok(located);
        }
        self.read_prepared(&hash, false, check)
    }

    /// Whether [`Self::read_located`] would find `hash`, judged from the
    /// location records and file lengths without reading cached or staged
    /// bytes. Eviction and content marks ask this for every unit they cover.
    fn holds_located(
        &self,
        hash: &[u8],
        include_staging: bool,
        rule: crate::core::storage::metadata_store::LocationRule,
    ) -> Result<bool> {
        let hash = crate::core::helpers::try_bytes_into(hash)?;
        if self
            .read_staged(&hash, include_staging, rule, true, &mut accept_any)?
            .is_some()
        {
            return Ok(true);
        }
        if let Some(directory) = self.staging_directory()?
            && self
                .db
                .with_crypto(|keys| super::incoming_units::contains(keys, &directory, &hash))?
        {
            return Ok(true);
        }
        let located = self.db.with_read_tx(|tx| {
            Ok(self.cache.holds_unit(&self.root, tx, &hash, rule)?
                || super::full_storage::holds_unit(tx, &hash, rule)?)
        })?;
        if located || !include_staging {
            return Ok(located);
        }
        Ok(self.read_prepared(&hash, true, &mut accept_any)?.is_some())
    }

    fn read_staged(
        &self,
        hash: &[u8; 32],
        include_staging: bool,
        rule: crate::core::storage::metadata_store::LocationRule,
        probe: bool,
        check: &mut UnitCheck<'_>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        if !include_staging {
            return Ok(None);
        }
        let Some(directory) = self.staging_directory()? else {
            return Ok(None);
        };
        let mut open_file_missing = false;
        let staged = self.db.with_read_tx(|tx| {
            self.read_unit(
                tx,
                &directory,
                hash,
                &mut open_file_missing,
                rule,
                probe,
                &mut *check,
            )
        })?;
        // Staged bytes are this device's own; a unit is named by its
        // plaintext, so the reader's check opens them.
        if staged.is_some() || !open_file_missing {
            return Ok(staged);
        }
        // A seal may have renamed the file after the original snapshot.
        let staged = self.db.with_read_tx(|tx| {
            self.read_unit(tx, &directory, hash, &mut false, rule, probe, &mut *check)
        })?;
        Ok(staged)
    }

    fn read_prepared(
        &self,
        hash: &[u8; 32],
        probe: bool,
        check: &mut UnitCheck<'_>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        let Some(directory) = self.staging_directory()? else {
            return Ok(None);
        };
        let prepared = self.db.with_read_tx(|tx| {
            Self::read_prepared_unit(tx, &directory, self.owner, hash, probe, &mut *check)
        })?;
        Ok(prepared)
    }
}

/// A copy offered to a reader's check; a probe takes it unchecked.
fn offer(
    stated: StatedEncryption,
    bytes: Vec<u8>,
    probe: bool,
    check: &mut UnitCheck<'_>,
) -> Option<(StatedEncryption, Vec<u8>)> {
    if probe {
        return Some((stated, bytes));
    }
    check(stated, &bytes).ok().map(|stated| (stated, bytes))
}

/// Take the first copy as held, for callers that check it themselves.
fn accept_any(stated: StatedEncryption, _bytes: &[u8]) -> Result<StatedEncryption> {
    Ok(stated)
}

impl crate::core::storage::LocatedCiphertext for LocatedReader {
    fn read(
        &self,
        hash: &[u8],
        include_staging: bool,
        record_access: bool,
        check: &mut UnitCheck<'_>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        self.read_located(
            hash,
            include_staging,
            record_access,
            crate::core::storage::metadata_store::LocationRule::Reader,
            check,
        )
    }

    fn holds(&self, hash: &[u8]) -> Result<bool> {
        self.holds_located(
            hash,
            true,
            crate::core::storage::metadata_store::LocationRule::Reader,
        )
    }

    fn stores_to_confirm(&self, hash: &[u8; 32]) -> Result<Option<Vec<StoreId>>> {
        self.db.with_read_tx(|tx| {
            let unit = crate::core::index::UnitRef {
                id: *hash,
                plain_len: 0,
            };
            if !crate::core::storage::anchor_locks::content_expired(tx, &[unit])? {
                return Ok(None);
            }
            // A local volume that cannot be asked confirms nothing.
            if !self
                .cache
                .confirms_absent(&self.root, tx, hash)
                .unwrap_or(false)
                || !super::full_storage::confirms_absent(tx, hash).unwrap_or(false)
            {
                return Ok(None);
            }
            let mut stores = crate::core::storage::local_policy::content_store_ids(tx)?;
            // This device's own full storage has answered above; with no
            // other store to ask, its answer is the whole of it.
            let own = super::full_storage::configuration(tx)?;
            if let Some(own) = &own {
                stores.remove(&own.id);
            }
            Ok((own.is_some() || !stores.is_empty()).then(|| stores.into_iter().collect()))
        })
    }

    fn read_pinned(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .read_located(
                hash,
                true,
                false,
                crate::core::storage::metadata_store::LocationRule::All,
                &mut accept_any,
            )?
            .map(|(_, bytes)| bytes))
    }

    fn promote_received(&self, locator: &PackLocator) -> Result<()> {
        if let Some(directory) = self.staging_directory()? {
            self.move_received_hashes(
                &directory,
                locator.units().iter().map(|(hash, _, _)| *hash),
            )?;
        }
        Ok(())
    }

    fn recover_received(&self) -> Result<()> {
        if let Some(directory) = self.staging_directory()? {
            let hashes = self
                .db
                .with_crypto(|keys| super::incoming_units::recovered(keys, &directory))?;
            if let Err(error) = self.move_received_hashes(&directory, hashes) {
                tracing::debug!(%error, "Received units still await their cache ranges");
            }
        }
        Ok(())
    }

    fn store_fetched(
        &self,
        hash: &[u8],
        encryption: crate::core::index::UnitEncryption,
        data: &[u8],
    ) -> Result<bool> {
        let hash = crate::core::helpers::try_bytes_into(hash)?;
        match self.db.with_read_tx(|tx| {
            self.cache
                .store_unit(&self.root, tx, &hash, encryption, data)
        })? {
            Some(stored) => Ok(stored),
            None => {
                self.db.with_crypto(|keys| {
                    super::incoming_units::write(
                        keys,
                        &self.root,
                        &self.space,
                        &hash,
                        encryption,
                        data,
                    )
                })?;
                Ok(true)
            }
        }
    }

    fn release_unit(
        &self,
        hash: &[u8; 32],
        is_live: &dyn Fn(&[u8; 32]) -> Result<bool>,
    ) -> Result<u64> {
        let staged = self
            .staging_directory()?
            .as_ref()
            .map(|dir| {
                self.db
                    .with_crypto(|keys| super::incoming_units::remove(keys, dir, &self.space, hash))
            })
            .transpose()?
            .unwrap_or(0);
        self.db.with_read_tx(|tx| {
            let cached = self.cache.release_unit(&self.root, tx, hash)?;
            let full = super::full_storage::release_unit(tx, hash, is_live)?;
            Ok(staged + cached + full)
        })
    }

    fn remove_mirrored_pack(&self, locator: &PackLocator) -> Result<()> {
        if let Some(directory) = self.staging_directory()? {
            self.db.with_crypto(|keys| {
                for group in &locator.groups {
                    for (hash, _, _) in &group.units {
                        super::incoming_units::remove_copy(
                            keys,
                            &directory,
                            &self.space,
                            hash,
                            group.encryption(),
                        )?;
                    }
                }
                Ok(())
            })?;
        }
        self.db
            .with_read_tx(|tx| self.cache.remove_pack(&self.root, tx, locator.pack))
    }

    fn cached_pack_for_transfer(&self, locator: &PackLocator) -> Result<Option<Vec<u8>>> {
        self.db
            .with_read_tx(|tx| self.cache.transfer_pack(&self.root, tx, locator))
    }

    #[cfg(test)]
    fn remove_received_for_test(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        if let Some(directory) = self.staging_directory()?
            && let Some(bytes) = self.db.with_crypto(|keys| {
                let Some((encryption, bytes)) =
                    super::incoming_units::read(keys, &directory, hash)?
                else {
                    return Ok(None);
                };
                super::incoming_units::remove_copy(
                    keys,
                    &directory,
                    &self.space,
                    hash,
                    encryption,
                )?;
                Ok(Some(bytes))
            })?
        {
            return Ok(Some(bytes));
        }
        self.db.with_read_tx(|tx| {
            let bytes = self.cache.read_unit(
                &self.root,
                tx,
                hash,
                false,
                crate::core::storage::metadata_store::LocationRule::Reader,
                &mut accept_any,
            )?;
            self.cache.release_unit(&self.root, tx, hash)?;
            Ok(bytes.map(|(_, bytes)| bytes))
        })
    }

    fn store_pack(&self, locator: &PackLocator, data: &[u8]) -> Result<()> {
        self.db
            .with_read_tx(|tx| self.cache.store_pack(&self.root, tx, locator, data))
    }

    fn allocated_cache_bytes(&self) -> Result<u64> {
        self.cache.allocated_bytes(&self.root)
    }

    fn evict(
        &self,
        budget_bytes: u64,
        protected: &HashSet<[u8; 32]>,
    ) -> Result<crate::core::storage::CacheEviction> {
        self.db
            .with_read_tx(|tx| self.cache.evict(&self.root, tx, budget_bytes, protected))
    }
}

fn open_pack_name(name: &str) -> bool {
    name.strip_prefix("open-")
        .and_then(|name| name.strip_suffix(".pack"))
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn sealing_pack_name(name: &str) -> Option<(u64, &str)> {
    let (slot, open_name) = name.strip_prefix("sealing-")?.split_once('-')?;
    if slot.len() != 16 || !open_pack_name(open_name) {
        return None;
    }
    Some((u64::from_str_radix(slot, 16).ok()?, open_name))
}

fn ensure_full_pending_index(db: &MetadataStore, device: DeviceId) -> Result<()> {
    let tx = db.read()?;
    if tx
        .get_raw(Table::Settings, FULL_PENDING_INITIALIZED)?
        .is_none()
        && crate::core::storage::checkpoint_fence::current(&tx)?.is_none()
    {
        // Populate the local index once for vaults created before it existed.
        let write = db.write()?;
        let end = [READY_PREFIX, &[255; 9]].concat();
        tx.visit_sealed::<Catalogue>(Table::Settings, READY_PREFIX, Some(&end), |key, row| {
            let pack = row.0.pack.pack_id().ok_or(Error::Aborted)?;
            if key != ready_key(pack.slot()) || pack.owner() != device {
                return Err(Error::Corrupted(
                    "Remote preparation identity differs".into(),
                ));
            }
            if !super::full_storage::confirmed(&tx, pack)? {
                write.put_raw(Table::Settings, &full_pending_key(pack.slot()), &[])?;
            }
            Ok(())
        })?;
        initialize_full_pending_index(&write)?;
        write.commit()?;
    }
    Ok(())
}

pub(super) fn recover_open_packs(path: &std::path::Path, inner: &mut VaultInner) -> Result<()> {
    ensure_full_pending_index(&inner.db, inner.device_id)?;
    let tx = inner.db.read()?;
    let mut rows = std::collections::BTreeMap::new();
    tx.visit_sealed::<LocalOpenStagingPack>(Table::OpenStagingPacks, &[], None, |name, row| {
        let name = std::str::from_utf8(name)
            .ok()
            .filter(|name| open_pack_name(name))
            .ok_or_else(|| Error::Corrupted("Invalid open staging filename".into()))?;
        rows.insert(name.to_owned(), (row, Vec::new()));
        Ok(())
    })?;
    tx.visit_sealed::<LocalOpenStagingUnit>(Table::OpenStagingUnits, &[], None, |key, unit| {
        let (hash, name) = key
            .split_at_checked(32)
            .ok_or_else(|| Error::Corrupted("Invalid open staging unit key".into()))?;
        let name = std::str::from_utf8(name)
            .map_err(|_| Error::Corrupted("Invalid open staging unit filename".into()))?;
        let (_, units) = rows
            .get_mut(name)
            .ok_or_else(|| Error::Corrupted("Open staging unit has no pack".into()))?;
        units.push((
            crate::core::helpers::try_bytes_into(hash)?,
            unit.offset_bytes,
            u64::from(unit.length_bytes),
            crate::core::storage::pack_slots::encryption_from_row(
                unit.encryption.as_ref().ok_or_else(|| {
                    Error::Corrupted("Open staging unit has no encryption".into())
                })?,
            )?,
        ));
        Ok(())
    })?;
    let directory = match spool(path, false) {
        Ok(directory) => directory,
        Err(Error::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound && rows.is_empty() =>
        {
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let mut changed = false;
    for entry in std::fs::read_dir(directory.path())? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Some((slot, open_name)) = sealing_pack_name(name) {
            if rows.contains_key(open_name) {
                directory.replace(name, open_name)?;
            } else if tx
                .get_sealed::<Catalogue>(Table::Settings, &ready_key(slot))?
                .is_some()
            {
                directory.replace(name, &spool_name(slot))?;
            } else {
                directory.remove(name)?;
            }
            changed = true;
        } else if let Some(slot) = name
            .strip_suffix(".pack")
            .filter(|slot| slot.len() == 16)
            .and_then(|slot| u64::from_str_radix(slot, 16).ok())
        {
            let confirmed = match tx.get_sealed::<Catalogue>(Table::Settings, &ready_key(slot))? {
                Some(catalogue) => {
                    let pack = catalogue.0.pack.pack_id().ok_or(Error::Aborted)?;
                    super::full_storage::confirmed(&tx, pack)?
                }
                None => true,
            };
            if confirmed {
                directory.remove(name)?;
                changed = true;
            }
        } else if open_pack_name(name) && !rows.contains_key(name) {
            directory.remove(name)?;
            changed = true;
        }
    }
    if changed {
        directory.sync()?;
    }
    let mut packs = std::collections::BTreeMap::new();
    let mut shared: Option<Arc<PrivateDirectory>> = None;
    for (name, (row, mut units)) in rows {
        let tail = match (row.owner_kind, row.file_id) {
            (1, None) => PackTail::Shared,
            (2, Some(file)) => PackTail::File(FileId(crate::core::helpers::try_bytes_into(&file)?)),
            (3, None) => PackTail::Repair,
            (4, Some(file)) => {
                PackTail::LocalFile(FileId(crate::core::helpers::try_bytes_into(&file)?))
            }
            _ => return Err(Error::Corrupted("Invalid open staging pack owner".into())),
        };
        if row.length_bytes == 0 || row.length_bytes >= PACK_LENGTH_UPPER_BOUND_BYTES {
            return Err(Error::Corrupted("Invalid open staging pack length".into()));
        }
        units.sort_unstable_by_key(|unit| unit.1);
        let mut end = 0u64;
        for (_, offset, length, _) in &units {
            if *offset != end
                || !(u64::from(PACKED_UNIT_OVERHEAD_BYTES) + 1..=MAX_UNIT_CIPHERTEXT_BYTES)
                    .contains(length)
            {
                return Err(Error::Corrupted("Invalid open staging unit range".into()));
            }
            end = end
                .checked_add(*length)
                .ok_or_else(|| Error::Corrupted("Open staging unit range overflow".into()))?;
        }
        if end != row.length_bytes {
            return Err(Error::Corrupted(
                "Open staging ranges do not cover the committed prefix".into(),
            ));
        }
        let directory = match &shared {
            Some(directory) => directory.clone(),
            None => shared.insert(Arc::new(spool(path, false)?)).clone(),
        };
        let file = directory.open_file(&name, false)?;
        let file_length = file.metadata()?.len();
        if file_length < row.length_bytes {
            return Err(Error::Corrupted(
                "Open staging pack lost committed bytes".into(),
            ));
        }
        if file_length > row.length_bytes {
            file.set_len(row.length_bytes)?;
            file.sync_all()?;
        }
        packs.insert(
            name.clone(),
            OpenPack {
                space: inner.staging_space.clone(),
                tail,
                committed_length_bytes: row.length_bytes,
                directory,
                name,
                length_bytes: row.length_bytes,
                hashes: units.iter().map(|unit| unit.0).collect(),
                locator: locator_size(&units),
                units,
                updated: Instant::now(),
                updated_epoch_ms: row.updated_epoch_ms,
            },
        );
    }
    drop(tx);
    inner.remote_packs = packs;
    Ok(())
}

fn validate_prepared(
    tx: &impl TxRead,
    own: DeviceId,
    locator: PackLocator,
) -> Result<PreparedRemotePack> {
    let identity = locator
        .pack
        .pack_id()
        .filter(|id| id.owner() == own)
        .ok_or_else(|| Error::Corrupted("Remote preparation owner or identity differs".into()))?;
    if identity.length_bytes() >= PACK_LENGTH_UPPER_BOUND_BYTES {
        return Err(Error::Corrupted(
            "Prepared remote pack exceeds its producer bound".into(),
        ));
    }
    let reservation = crate::core::storage::pack_slots::reservation(tx, own, identity.slot())?;
    let prepared = crate::core::storage::pack_slots::prepared(tx, reservation)?
        .filter(|prepared| prepared.pack_id == identity)
        .ok_or_else(|| Error::Corrupted("Remote preparation is missing its frozen slot".into()))?;
    if crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?
        != prepared.units_root
    {
        return Err(Error::Corrupted(
            "Remote preparation catalogue root differs".into(),
        ));
    }
    let file = tx
        .get_sealed::<Vec<u8>>(Table::Settings, &staging_file_key(identity.slot()))?
        .map(|bytes| crate::core::helpers::try_bytes_into(&bytes).map(FileId))
        .transpose()?;
    Ok(PreparedRemotePack {
        prepared,
        locator,
        file,
    })
}

pub(super) fn has_store_confirmation(
    tx: &impl TxRead,
    store: &StoreId,
    identity: crate::core::index::PackId,
) -> Result<bool> {
    let Some(intern) = crate::core::storage::pack_slots::intern_id(tx, identity)? else {
        return Ok(false);
    };
    Ok(tx.get_sealed::<u64>(
        Table::StorePacks,
        &crate::core::storage::metadata_store::store_pack_key(store, intern),
    )? == Some(identity.length_bytes()))
}

pub(super) fn initialize_full_pending_index(tx: &WriteTx<'_>) -> Result<()> {
    tx.put_raw(Table::Settings, FULL_PENDING_INITIALIZED, &[])
}

fn remove_preparation(tx: &WriteTx<'_>, slot: u64) -> Result<()> {
    tx.remove_raw(Table::Settings, &ready_key(slot))?;
    tx.remove_raw(Table::Settings, &publication_key(slot))?;
    tx.remove_raw(Table::Settings, &staging_file_key(slot))?;
    tx.remove_raw(Table::Settings, &full_pending_key(slot))
}

fn stage_remote_pack_completion(
    tx: &WriteTx<'_>,
    own: DeviceId,
    prepared: &PreparedRemotePack,
    store: &StoreId,
    required_stores: &[StoreId],
    keep_full_staging: bool,
    pending: Option<&BTreeMap<crate::core::index::PackId, [u8; 32]>>,
) -> Result<bool> {
    let identity = prepared.prepared.pack_id;
    if !has_store_confirmation(tx, store, identity)? {
        return Err(Error::InvalidConfig(
            "Remote pack has no positive store confirmation".into(),
        ));
    }
    if crate::core::storage::pack_slots::publication(tx, identity)?
        .is_none_or(|(_, _, _, active)| !active)
        && pending.and_then(|roots| roots.get(&identity)) != Some(&prepared.prepared.units_root)
    {
        return Err(Error::InvalidConfig(
            "Remote pack has no admitted publication".into(),
        ));
    }
    let key = ready_key(identity.slot());
    let Some(actual) = tx.get_sealed::<Catalogue>(Table::Settings, &key)? else {
        return Ok(true);
    };
    if validate_prepared(tx, own, actual.0)? != *prepared {
        return Err(Error::Corrupted("Remote preparation changed".into()));
    }
    if keep_full_staging && !super::full_storage::confirmed(tx, identity)? {
        return Ok(false);
    }
    for required in required_stores {
        if !has_store_confirmation(tx, required, identity)? {
            return Ok(false);
        }
    }
    remove_preparation(tx, identity.slot())?;
    Ok(true)
}

pub(super) fn finish_full_storage_transfer(
    tx: &WriteTx<'_>,
    prepared: &PreparedRemotePack,
    stores: &[StoreId],
) -> Result<()> {
    let slot = prepared.prepared.pack_id.slot();
    tx.remove_raw(Table::Settings, &full_pending_key(slot))?;
    let Some(store) = stores.first() else {
        // No configured store is owed this pack, so its preparation goes.
        if tx
            .get_raw(Table::Settings, &publication_key(slot))?
            .is_none()
        {
            remove_preparation(tx, slot)?;
        }
        return Ok(());
    };
    if has_store_confirmation(tx, store, prepared.prepared.pack_id)? {
        stage_remote_pack_completion(
            tx,
            prepared.prepared.pack_id.owner(),
            prepared,
            store,
            stores,
            true,
            None,
        )?;
    }
    Ok(())
}

pub(super) fn remove_full_storage_spool(path: &std::path::Path, slot: u64) -> Result<()> {
    let directory = match spool(path, false) {
        Ok(directory) => directory,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    match directory.remove(&spool_name(slot)) {
        Ok(()) => directory.sync(),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
thread_local! {
    static FULL_READY_ROWS_VISITED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn full_storage_packs(
    tx: &impl TxRead,
    device: DeviceId,
    limit: usize,
) -> Result<Vec<PreparedRemotePack>> {
    let end = [FULL_PENDING_PREFIX, &[255; 9]].concat();
    let mut after = FULL_PENDING_PREFIX.to_vec();
    let mut packs = Vec::new();
    while packs.len() < limit {
        let rows = tx.range_raw_bounded(
            Table::Settings,
            &after,
            Some(&end),
            limit - packs.len(),
            FULL_PENDING_PREFIX.len() + 8,
            0,
        )?;
        if rows.is_empty() {
            break;
        }
        for (key, _) in rows {
            let slot = u64::from_be_bytes(crate::core::helpers::try_bytes_into(
                &key[FULL_PENDING_PREFIX.len()..],
            )?);
            #[cfg(test)]
            FULL_READY_ROWS_VISITED.with(|count| count.set(count.get() + 1));
            let catalogue = tx
                .get_sealed::<Catalogue>(Table::Settings, &ready_key(slot))?
                .ok_or_else(|| Error::Corrupted("Full pending pack has no preparation".into()))?;
            let identity = catalogue.0.pack.pack_id().ok_or(Error::Aborted)?;
            if identity.slot() != slot {
                return Err(Error::Corrupted("Full pending pack slot differs".into()));
            }
            if crate::core::storage::pack_slots::publication(tx, identity)?
                .is_some_and(|(_, _, _, active)| active)
            {
                packs.push(validate_prepared(tx, device, catalogue.0)?);
            }
            after = key;
        }
        after.push(0);
    }
    Ok(packs)
}

fn cache_completed_spools(
    path: &std::path::Path,
    cas: &ContentAddressedStorage,
    prepared: &[PreparedRemotePack],
) -> Result<()> {
    let directory = spool(path, false)?;
    for pack in prepared {
        let name = spool_name(pack.prepared.pack_id.slot());
        match directory.open_file(&name, false) {
            Ok(mut file) => {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                if pack.locator.pack.matches_payload(&bytes)
                    && let Err(error) = cas.cache_confirmed_pack(&pack.locator, &bytes)
                {
                    tracing::debug!(%error, "Could not retain a confirmed pack in the read cache");
                }
            }
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
        match directory.remove(&name) {
            Ok(()) => (),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    directory.sync()
}

fn persist_remote_pack_direct(
    db: &crate::core::storage::MetadataStore,
    device_id: DeviceId,
    open: &OpenPack,
) -> Result<PreparedRemotePack> {
    let length_bytes = open.length_bytes;
    if length_bytes == 0 {
        return Err(Error::Corrupted("Remote pack payload is empty".into()));
    }
    if length_bytes >= PACK_LENGTH_UPPER_BOUND_BYTES {
        return Err(Error::InvalidConfig(
            "Remote pack exceeds its producer bound".into(),
        ));
    }
    let directory = &open.directory;
    let file = directory.open_file(&open.name, false)?;
    if file.metadata()?.len() != length_bytes {
        return Err(Error::Corrupted("Open pack length changed".into()));
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file)?;
    let hash = *hasher.finalize().as_bytes();
    let tx = db.write()?;
    let reservation = crate::core::storage::pack_slots::reserve(&tx, device_id)?;
    let identity =
        crate::core::index::PackId::new(device_id, reservation.slot(), hash, length_bytes)?;
    let locator = PackLocator::from_units(ObjectName::pack_slot(identity), open.units.clone());
    let root = crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?;
    let name = spool_name(identity.slot());
    let prepared = crate::core::storage::pack_slots::prepare(
        &tx,
        reservation,
        identity.hash(),
        identity.length_bytes(),
        root,
    )?;
    tx.put_sealed(
        Table::Settings,
        &ready_key(identity.slot()),
        &Catalogue(locator.clone()),
    )?;
    tx.put_raw(Table::Settings, &full_pending_key(identity.slot()), &[])?;
    // This device wrote every byte of the pack.
    crate::core::storage::verified_positions::record_pack(&tx, identity)?;
    let file = match open.tail {
        PackTail::File(file) => Some(file),
        _ => None,
    };
    if let Some(file) = file {
        tx.put_sealed(
            Table::Settings,
            &staging_file_key(identity.slot()),
            &file.0.to_vec(),
        )?;
    }
    if open.publishes_on_seal() {
        tx.put_sealed(
            Table::Settings,
            &publication_key(identity.slot()),
            &Vec::<u8>::new(),
        )?;
    }
    if open.committed_length_bytes != 0 {
        tx.remove_raw(Table::OpenStagingPacks, open.name.as_bytes())?;
        for (hash, _, _, _) in &open.units {
            tx.remove_raw(Table::OpenStagingUnits, &open_unit_key(hash, &open.name))?;
        }
    }
    // The intermediate name carries both destinations. Recovery selects one
    // using the committed metadata, even after a crash in either rename.
    let intermediate = format!("sealing-{:016x}-{}", identity.slot(), open.name);
    directory.replace(&open.name, &intermediate)?;
    if let Err(error) = directory.sync() {
        directory.replace(&intermediate, &open.name)?;
        return Err(error);
    }
    let result = tx.commit();
    if let Err(error) = result {
        if db
            .read()?
            .get_sealed::<Catalogue>(Table::Settings, &ready_key(identity.slot()))?
            .is_none()
        {
            directory.replace(&intermediate, &open.name)?;
            directory.sync()?;
            return Err(error);
        }
    }
    directory.replace(&intermediate, &name)?;
    directory.sync()?;
    Ok(PreparedRemotePack {
        prepared,
        locator,
        file,
    })
}

impl VaultInner {
    pub(super) fn release_peer_confirmed_staging(&self) -> Result<()> {
        if !self.membership.is_authorized(&self.device_id, u64::MAX) {
            return Ok(());
        }
        let required = self.db.local_stores()?;
        let path = self.owner_lease()?.vault_path().to_owned();
        let directory = match spool(&path, false) {
            Ok(directory) => directory,
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let tx = self.db.read()?;
        // Every eviction round calls this under the vault lock; without a peer
        // that could confirm, visiting each kept preparation finds nothing.
        if !self.has_confirming_peer(&tx)? {
            return Ok(());
        }
        let end = [READY_PREFIX, &[255; 9]].concat();
        let mut completed = Vec::new();
        tx.visit_sealed::<Catalogue>(Table::Settings, READY_PREFIX, Some(&end), |_, catalogue| {
            let pack = validate_prepared(&tx, self.device_id, catalogue.0)?;
            let identity = pack.prepared.pack_id;
            if crate::core::storage::pack_slots::publication(&tx, identity)?
                .is_some_and(|(_, _, _, active)| active)
                && self.peer_confirms_staged_pack(&tx, &pack.locator)?
            {
                let mut awaiting_store = false;
                for store in &required {
                    awaiting_store |= !has_store_confirmation(&tx, &store.id, identity)?;
                }
                completed.push((pack, awaiting_store));
            }
            Ok(())
        })?;
        drop(tx);
        for (pack, awaiting_store) in completed {
            let slot = pack.prepared.pack_id.slot();
            let name = spool_name(slot);
            let mut file = match directory.open_file(&name, false) {
                Ok(file) => file,
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            if !pack.locator.pack.matches_payload(&bytes) {
                continue;
            }
            self.cas.cache_confirmed_pack(&pack.locator, &bytes)?;
            if !awaiting_store {
                let tx = self.db.write()?;
                remove_preparation(&tx, slot)?;
                tx.commit()?;
            }
            remove_full_storage_spool(&path, slot)?;
            self.staging_space.transferred();
        }
        Ok(())
    }

    fn new_remote_pack(&self, path: &std::path::Path, tail: PackTail) -> Result<OpenPack> {
        let mut pack = OpenPack::new(path, tail, self.staging_space.clone())?;
        pack.updated_epoch_ms = self.clock.now_ms();
        Ok(pack)
    }

    pub(super) fn total_remote_pack_bytes(&self) -> u64 {
        self.remote_packs.values().map(|p| p.length_bytes).sum()
    }

    pub(super) fn remote_pack_delay_ms(&self) -> Option<u64> {
        self.remote_packs
            .values()
            .filter(|open| !matches!(open.tail, PackTail::LocalFile(_)))
            .map(|open| self.pack_delay_ms(open))
            .min()
    }

    fn pack_delay_ms(&self, pack: &OpenPack) -> u64 {
        let options = self.write_options.remote_packs;
        if pack.publishes_on_seal() && pack.at_seal_size(options) {
            0
        } else {
            pack.remaining_idle_ms(self.clock.now_ms(), options)
        }
    }

    pub(super) fn staged_pack_delay_ms(&self) -> Option<u64> {
        if self.staged_publication_pending || self.full_storage_pending {
            return Some(0);
        }
        self.remote_packs
            .values()
            .filter(|pack| pack.publishes_on_seal())
            .map(|pack| self.pack_delay_ms(pack))
            .min()
    }

    pub(super) fn restore_staged_publication_pending(&mut self) -> Result<()> {
        let end = [PUBLICATION_PREFIX, &[255; 9]].concat();
        self.staged_publication_pending = !self
            .db
            .read()?
            .range_raw(Table::Settings, PUBLICATION_PREFIX, Some(&end), 1)?
            .is_empty();
        Ok(())
    }

    /// With no configured store a pack held in full storage is owed to no
    /// one: release the preparations kept for one. Runs once per change to
    /// an empty store set, recorded like a settled configured set.
    pub(super) fn settle_staging_without_store(&mut self) -> Result<()> {
        const PAGE: usize = 256;
        if self.own_role() != crate::core::Role::Full
            || !self.membership.is_authorized(&self.device_id, u64::MAX)
            || !self.db.local_stores()?.is_empty()
        {
            return Ok(());
        }
        let scope = vec![1u8];
        {
            let tx = self.db.read()?;
            // A checkpoint materialization owns the database until it ends;
            // the next open settles instead.
            if crate::core::storage::checkpoint_fence::current(&tx)?.is_some()
                || tx
                    .get_sealed::<Vec<u8>>(Table::Settings, SETTLED_STORES)?
                    .as_ref()
                    == Some(&scope)
            {
                return Ok(());
            }
        }
        let end = [READY_PREFIX, &[255; 9]].concat();
        let mut after = READY_PREFIX.to_vec();
        let mut released_count = 0;
        loop {
            let tx = self.db.read()?;
            let rows = tx.range_raw(Table::Settings, &after, Some(&end), PAGE)?;
            let mut released = Vec::new();
            for (key, _) in &rows {
                let slot = key
                    .get(READY_PREFIX.len()..)
                    .and_then(|slot| <[u8; 8]>::try_from(slot).ok())
                    .map(u64::from_be_bytes)
                    .ok_or_else(|| Error::Corrupted("Remote preparation key differs".into()))?;
                if tx
                    .get_raw(Table::Settings, &publication_key(slot))?
                    .is_some()
                    || tx
                        .get_raw(Table::Settings, &full_pending_key(slot))?
                        .is_some()
                {
                    continue;
                }
                let catalogue = tx
                    .get_sealed::<Catalogue>(Table::Settings, key)?
                    .ok_or(Error::Aborted)?;
                if let Some(pack) = catalogue.0.pack.pack_id()
                    && pack.slot() == slot
                    && super::full_storage::confirmed(&tx, pack)?
                {
                    released.push(slot);
                }
            }
            drop(tx);
            let last = rows.last().map(|(key, _)| [key.as_slice(), &[0]].concat());
            let write = self.db.write()?;
            for slot in &released {
                remove_preparation(&write, *slot)?;
            }
            released_count += released.len();
            if last.is_none() {
                write.put_sealed(Table::Settings, SETTLED_STORES, &scope)?;
            }
            write.commit()?;
            match last {
                Some(next) => after = next,
                None => break,
            }
        }
        if released_count != 0 {
            tracing::info!(released_count, "Released preparations kept without a store");
        }
        Ok(())
    }

    pub(super) fn restore_full_storage_pending(&mut self) -> Result<()> {
        if self.own_role() != crate::core::Role::Full {
            self.full_storage_pending = false;
        } else if !self.full_storage_pending {
            ensure_full_pending_index(&self.db, self.device_id)?;
            self.full_storage_pending =
                !full_storage_packs(&self.db.read()?, self.device_id, 1)?.is_empty();
        }
        Ok(())
    }

    fn resume_staged_pack_publication(&mut self) -> Result<()> {
        if !self.staged_publication_pending {
            return Ok(());
        }
        let end = [PUBLICATION_PREFIX, &[255; 9]].concat();
        loop {
            let (key, pack) = {
                let tx = self.db.read()?;
                let Some((key, _)) = tx
                    .range_raw(Table::Settings, PUBLICATION_PREFIX, Some(&end), 1)?
                    .into_iter()
                    .next()
                else {
                    self.staged_publication_pending = false;
                    return Ok(());
                };
                if tx
                    .get_sealed::<Vec<u8>>(Table::Settings, &key)?
                    .is_none_or(|value| !value.is_empty())
                {
                    return Err(Error::Corrupted(
                        "Invalid staged pack publication marker".into(),
                    ));
                }
                let slot = u64::from_be_bytes(crate::core::helpers::try_bytes_into(
                    &key[PUBLICATION_PREFIX.len()..],
                )?);
                let catalogue = tx
                    .get_sealed::<Catalogue>(Table::Settings, &ready_key(slot))?
                    .ok_or_else(|| {
                        Error::Corrupted("Staged publication has no prepared pack".into())
                    })?;
                (key, validate_prepared(&tx, self.device_id, catalogue.0)?)
            };
            self.publish_staged_pack(&key, pack)?;
        }
    }

    fn publish_new_staged_pack(&mut self, pack: &PreparedRemotePack) -> Result<()> {
        self.staged_publication_pending = true;
        let result =
            self.publish_staged_pack(&publication_key(pack.prepared.pack_id.slot()), pack.clone());
        if result.is_ok() {
            self.staged_publication_pending = false;
        } else {
            self.publisher_signal.request();
        }
        result
    }

    fn publish_staged_pack(&mut self, key: &[u8], pack: PreparedRemotePack) -> Result<()> {
        let stale_inactive = {
            let tx = self.db.read()?;
            matches!(
                crate::core::storage::pack_slots::publication(&tx, pack.prepared.pack_id)?,
                Some((_, _, _, false))
            )
        };
        let records = if stale_inactive {
            None
        } else {
            super::pack_slots::slot_publication_records(self, pack.prepared, vec![pack.locator])?
        };
        let mut complete = |tx: &WriteTx<'_>| tx.remove_raw(Table::Settings, key);
        if let Some(records) = records {
            self.queue_with_preparation(
                records,
                self.current_epoch,
                &[],
                || {},
                CommitPreparation::AtomicLocal(&mut complete),
                true,
            )?;
        } else {
            let tx = self.db.write()?;
            let sealed = self.seal_pending_transaction(&tx)?;
            complete(&tx)?;
            tx.commit()?;
            if sealed != 0 {
                self.pending_observation = None;
            }
        }
        if self.own_role() == crate::core::Role::Full {
            self.full_storage_pending = true;
            self.publisher_signal.request();
        }
        Ok(())
    }

    pub(super) fn seal_due_staged_packs(&mut self) -> Result<()> {
        self.resume_staged_pack_publication()?;
        while let Some(key) = self
            .remote_packs
            .values()
            .filter(|pack| pack.publishes_on_seal() && self.pack_delay_ms(pack) == 0)
            .min_by_key(|pack| pack.updated)
            .map(|pack| pack.name.clone())
        {
            self.flush_remote_pack_key(&key)?;
        }
        Ok(())
    }

    fn flush_all_published_remote_packs_batch(&mut self) -> Result<()> {
        let mut keys: Vec<(Instant, OpenPackKey)> = self
            .remote_packs
            .iter()
            .filter(|(_, pack)| pack.publishes_on_seal())
            .map(|(key, pack)| (pack.updated, key.clone()))
            .collect();
        keys.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        if keys.is_empty() {
            return Ok(());
        }
        const SEAL_CHUNK: usize = 128;
        for chunk in keys.chunks(SEAL_CHUNK) {
            let chunk_keys: Vec<OpenPackKey> = chunk.iter().map(|(_, key)| key.clone()).collect();
            // Compute BLAKE3 hashes for all open packs in this chunk in parallel.
            let open_refs: Vec<(&OpenPackKey, &OpenPack)> = chunk_keys
                .iter()
                .filter_map(|key| self.remote_packs.get(key).map(|open| (key, open)))
                .collect();
            if open_refs.is_empty() {
                continue;
            }
            let workers = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1)
                .clamp(1, 8)
                .min(open_refs.len());
            let hashed: Vec<(&OpenPackKey, [u8; 32])> = if workers == 1 {
                open_refs
                    .iter()
                    .map(|(key, open)| {
                        let length_bytes = open.length_bytes;
                        if length_bytes == 0 {
                            return Err(Error::Corrupted("Remote pack payload is empty".into()));
                        }
                        if length_bytes >= PACK_LENGTH_UPPER_BOUND_BYTES {
                            return Err(Error::InvalidConfig(
                                "Remote pack exceeds its producer bound".into(),
                            ));
                        }
                        let file = open.directory.open_file(&open.name, false)?;
                        if file.metadata()?.len() != length_bytes {
                            return Err(Error::Corrupted("Open pack length changed".into()));
                        }
                        let mut hasher = blake3::Hasher::new();
                        hasher.update_reader(file)?;
                        Ok((*key, *hasher.finalize().as_bytes()))
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                let slice_len = open_refs.len().div_ceil(workers);
                let results: Vec<Result<Vec<(&OpenPackKey, [u8; 32])>>> =
                    std::thread::scope(|scope| {
                        let handles: Vec<_> = open_refs
                            .chunks(slice_len)
                            .map(|slice| {
                                scope.spawn(move || {
                                    slice
                                        .iter()
                                        .map(|(key, open)| {
                                            let length_bytes = open.length_bytes;
                                            if length_bytes == 0 {
                                                return Err(Error::Corrupted(
                                                    "Remote pack payload is empty".into(),
                                                ));
                                            }
                                            if length_bytes >= PACK_LENGTH_UPPER_BOUND_BYTES {
                                                return Err(Error::InvalidConfig(
                                                    "Remote pack exceeds its producer bound".into(),
                                                ));
                                            }
                                            let file =
                                                open.directory.open_file(&open.name, false)?;
                                            if file.metadata()?.len() != length_bytes {
                                                return Err(Error::Corrupted(
                                                    "Open pack length changed".into(),
                                                ));
                                            }
                                            let mut hasher = blake3::Hasher::new();
                                            hasher.update_reader(file)?;
                                            Ok((*key, *hasher.finalize().as_bytes()))
                                        })
                                        .collect::<Result<Vec<_>>>()
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|handle| handle.join().map_err(|_| Error::Aborted)?)
                            .collect()
                    });
                let mut out = Vec::with_capacity(open_refs.len());
                for group in results {
                    out.extend(group?);
                }
                out
            };

            let tx = self.db.write()?;
            let mut staged_renames = Vec::with_capacity(hashed.len());
            let mut prepared_batch = Vec::with_capacity(hashed.len());
            for (key, hash) in &hashed {
                let open = self.remote_packs.get(*key).ok_or(Error::Aborted)?;
                let length_bytes = open.length_bytes;
                let reservation = crate::core::storage::pack_slots::reserve(&tx, self.device_id)?;
                let identity = crate::core::index::PackId::new(
                    self.device_id,
                    reservation.slot(),
                    *hash,
                    length_bytes,
                )?;
                let locator =
                    PackLocator::from_units(ObjectName::pack_slot(identity), open.units.clone());
                let root = crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?;
                let final_name = spool_name(identity.slot());
                let prepared = crate::core::storage::pack_slots::prepare(
                    &tx,
                    reservation,
                    identity.hash(),
                    identity.length_bytes(),
                    root,
                )?;
                tx.put_sealed(
                    Table::Settings,
                    &ready_key(identity.slot()),
                    &Catalogue(locator.clone()),
                )?;
                tx.put_raw(Table::Settings, &full_pending_key(identity.slot()), &[])?;
                crate::core::storage::verified_positions::record_pack(&tx, identity)?;
                let file = match open.tail {
                    PackTail::File(file) => Some(file),
                    _ => None,
                };
                if let Some(file) = file {
                    tx.put_sealed(
                        Table::Settings,
                        &staging_file_key(identity.slot()),
                        &file.0.to_vec(),
                    )?;
                }
                tx.put_sealed(
                    Table::Settings,
                    &publication_key(identity.slot()),
                    &Vec::<u8>::new(),
                )?;
                if open.committed_length_bytes != 0 {
                    tx.remove_raw(Table::OpenStagingPacks, open.name.as_bytes())?;
                    for (unit_hash, _, _, _) in &open.units {
                        tx.remove_raw(
                            Table::OpenStagingUnits,
                            &open_unit_key(unit_hash, &open.name),
                        )?;
                    }
                }
                let intermediate = format!("sealing-{:016x}-{}", identity.slot(), open.name);
                staged_renames.push((
                    Arc::clone(&open.directory),
                    open.name.clone(),
                    intermediate,
                    final_name,
                    identity.slot(),
                ));
                prepared_batch.push(PreparedRemotePack {
                    prepared,
                    locator,
                    file,
                });
            }

            let mut renamed_count = 0usize;
            for (directory, open_name, intermediate, _, _) in &staged_renames {
                if let Err(error) = directory.replace(open_name, intermediate) {
                    for (dir, orig, inter, _, _) in &staged_renames[..renamed_count] {
                        let _ = dir.replace(inter, orig);
                    }
                    return Err(error);
                }
                renamed_count += 1;
            }
            if let Some((directory, _, _, _, _)) = staged_renames.first()
                && let Err(error) = directory.sync()
            {
                for (dir, orig, inter, _, _) in &staged_renames {
                    let _ = dir.replace(inter, orig);
                }
                return Err(error);
            }
            let commit_result = tx.commit();
            if let Err(error) = commit_result {
                let first_slot = staged_renames.first().map(|(_, _, _, _, slot)| *slot);
                let committed = match first_slot {
                    Some(slot) => self
                        .db
                        .read()?
                        .get_sealed::<Catalogue>(Table::Settings, &ready_key(slot))?
                        .is_some(),
                    None => false,
                };
                if !committed {
                    for (dir, orig, inter, _, _) in &staged_renames {
                        let _ = dir.replace(inter, orig);
                    }
                    if let Some((directory, _, _, _, _)) = staged_renames.first() {
                        let _ = directory.sync();
                    }
                    return Err(error);
                }
            }
            for (directory, _, intermediate, final_name, _) in &staged_renames {
                directory.replace(intermediate, final_name)?;
            }
            if let Some((directory, _, _, _, _)) = staged_renames.first() {
                directory.sync()?;
            }
            for key in &chunk_keys {
                self.remote_packs.remove(key);
            }
            self.publish_staged_packs_batch(prepared_batch)?;
        }
        Ok(())
    }

    fn publish_staged_packs_batch(&mut self, packs: Vec<PreparedRemotePack>) -> Result<()> {
        if packs.is_empty() {
            return Ok(());
        }
        self.staged_publication_pending = true;
        let mut all_records = Vec::with_capacity(packs.len() * 2);
        let mut pub_keys = Vec::with_capacity(packs.len());
        {
            let tx = self.db.read()?;
            for pack in packs {
                let key = publication_key(pack.prepared.pack_id.slot());
                let stale_inactive = matches!(
                    crate::core::storage::pack_slots::publication(&tx, pack.prepared.pack_id)?,
                    Some((_, _, _, false))
                );
                pub_keys.push(key);
                if !stale_inactive
                    && let Some(records) = super::pack_slots::slot_publication_records(
                        self,
                        pack.prepared,
                        vec![pack.locator],
                    )?
                {
                    all_records.extend(records);
                }
            }
        }
        let mut complete = |tx: &WriteTx<'_>| -> Result<()> {
            for key in &pub_keys {
                tx.remove_raw(Table::Settings, key)?;
            }
            Ok(())
        };
        let result = if !all_records.is_empty() {
            self.queue_with_preparation(
                all_records,
                self.current_epoch,
                &[],
                || {},
                CommitPreparation::AtomicLocal(&mut complete),
                true,
            )
            .map(drop)
        } else {
            let tx = self.db.write()?;
            let sealed = self.seal_pending_transaction(&tx)?;
            complete(&tx)?;
            tx.commit()?;
            if sealed != 0 {
                self.pending_observation = None;
            }
            Ok(())
        };
        if result.is_ok() {
            self.staged_publication_pending = false;
            if self.own_role() == crate::core::Role::Full {
                self.full_storage_pending = true;
                self.publisher_signal.request();
            }
        } else {
            self.publisher_signal.request();
        }
        result
    }

    pub(super) fn flush_remote_pack_key(
        &mut self,
        key: &OpenPackKey,
    ) -> Result<Option<PreparedRemotePack>> {
        let Some(open) = self.remote_packs.get(key) else {
            return Ok(None);
        };
        let publish = open.publishes_on_seal();
        let prepared = persist_remote_pack_direct(&self.db, self.device_id, open)?;
        self.remote_packs.remove(key);
        if publish {
            self.publish_new_staged_pack(&prepared)?;
        }
        Ok(Some(prepared))
    }

    /// Whether a shared open pack of this device holds `hash` under the epoch
    /// and subtree of `encryption`, in a scheme this build opens (the same
    /// rule as `reusable_location`). Such a pack is this device's own
    /// committed write, sealed and published by this device with nothing able
    /// to fence it first.
    pub(super) fn open_remote_pack_holds_as(
        &self,
        hash: &[u8; 32],
        encryption: UnitEncryption,
    ) -> bool {
        self.remote_packs.values().any(|pack| {
            !matches!(pack.tail, PackTail::LocalFile(_))
                && pack.units.iter().any(|(unit, _, _, held)| {
                    unit == hash && super::write_reuse::same_keys_and_opened(*held, encryption)
                })
        })
    }

    pub(super) fn open_remote_pack_contains(&self, hash: &[u8; 32]) -> bool {
        self.remote_packs
            .values()
            .any(|pack| !matches!(pack.tail, PackTail::LocalFile(_)) && pack.hashes.contains(hash))
    }

    pub(super) fn stage_private_references(
        &self,
        file: FileId,
        units: &[UnitRef],
    ) -> Result<Option<WritePackBatch>> {
        use crate::core::storage::metadata_store::{LocationRule, unit_locations_in};
        if units.is_empty()
            || !self
                .remote_packs
                .values()
                .any(|pack| matches!(pack.tail, PackTail::LocalFile(_)))
        {
            return Ok(None);
        }
        let mut builder = WritePackBuilder::new(
            self.owner_lease()?.vault_path().to_owned(),
            self.staging_space.clone(),
            self.write_options.remote_packs,
            false,
        );
        // Only a hint to buffer: the bound overstates compressed copies,
        // and the sealed pack is judged by its actual ciphertext.
        if units.iter().map(UnitRef::stored_len_bound).sum::<u64>() < MIN_PACK_BYTES {
            builder.buffer_small_body();
        }
        let tx = self.db.read()?;
        let keys = self.subtree_unit_keys(crate::core::index::SubtreeId::ROOT)?;
        let mut staged = HashSet::new();
        for unit in units {
            let locations = LocatedReader::open_locations(&tx, &unit.id, LocationRule::All)?;
            if locations.iter().any(|(name, _, _)| {
                self.remote_packs
                    .get(name)
                    .is_some_and(|pack| !matches!(pack.tail, PackTail::LocalFile(_)))
            }) {
                continue;
            }
            for (name, offset, length) in locations {
                let Some(pack) = self.remote_packs.get(&name) else {
                    continue;
                };
                if !unit_locations_in(&tx, &unit.id, LocationRule::Writer)?.is_empty()
                    || !staged.insert(unit.id)
                {
                    break;
                }
                let bytes =
                    LocatedReader::read_extent(&pack.directory, &name, offset, length, false)?
                        .ok_or(Error::ContentUnavailable)?;
                let encryption = keys
                    .encryption_of(&unit.id, &bytes)
                    .map_err(|_| Error::Corrupted("Staged ciphertext differs".into()))?;
                builder.add(unit.id, encryption, bytes)?;
                break;
            }
        }
        if staged.is_empty() {
            return Ok(None);
        }
        let needed = units.iter().map(|unit| unit.id).collect();
        builder.prepare(self, file, &needed, false).map(Some)
    }

    #[cfg(test)]
    pub(super) fn corrupt_staging_pack_for_test(&mut self, hash: &[u8; 32]) -> Result<()> {
        let pack = self
            .remote_packs
            .values_mut()
            .find(|pack| pack.hashes.contains(hash))
            .ok_or(Error::ContentUnavailable)?;
        let (_, offset, _, _) = pack
            .units
            .iter()
            .find(|(unit, _, _, _)| unit == hash)
            .ok_or(Error::ContentUnavailable)?;
        let mut file = pack.directory.open_file(&pack.name, false)?;
        file.seek(SeekFrom::Start(*offset))?;
        let mut first = [0];
        file.read_exact(&mut first)?;
        file.seek(SeekFrom::Start(*offset))?;
        file.write_all(&[first[0] ^ 1])?;
        file.sync_all()?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn remove_staging_pack_for_test(&mut self, hash: &[u8; 32]) -> Result<()> {
        let name = self
            .remote_packs
            .values()
            .find(|pack| pack.hashes.contains(hash))
            .map(|pack| pack.name.clone())
            .ok_or(Error::Aborted)?;
        let pack = self.remote_packs.remove(&name).ok_or(Error::Aborted)?;
        let tx = self.db.write()?;
        tx.remove_raw(Table::OpenStagingPacks, name.as_bytes())?;
        for (unit, _, _, _) in &pack.units {
            tx.remove_raw(Table::OpenStagingUnits, &open_unit_key(unit, &name))?;
        }
        tx.commit()?;
        pack.directory.remove(&name)?;
        pack.directory.sync()
    }

    fn appendable_pack_key(&self, tail: PackTail) -> Option<OpenPackKey> {
        self.remote_packs
            .values()
            .find(|pack| {
                pack.tail == tail
                    && pack.length_bytes < self.write_options.remote_packs.pack_target_bytes
            })
            .map(|pack| pack.name.clone())
    }

    fn expired_remote_pack_key(&self, force: bool) -> Option<OpenPackKey> {
        self.remote_packs
            .iter()
            .filter(|(_, open)| !matches!(open.tail, PackTail::LocalFile(_)))
            .filter(|(_, open)| force || self.pack_delay_ms(open) == 0)
            .min_by_key(|(_, open)| open.updated)
            .map(|(key, _)| key.clone())
    }

    pub(super) fn flush_remote_pack(&mut self, force: bool) -> Result<Option<PreparedRemotePack>> {
        self.resume_staged_pack_publication()?;
        let Some(key) = self.expired_remote_pack_key(force) else {
            return Ok(None);
        };
        self.flush_remote_pack_key(&key)
    }
}

impl Vault {
    /// Seal all open publication tails and mirror the completed Full write batch.
    pub fn flush_full_write_batch(&self) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            {
                let mut inner = self.lock_inner()?;
                if inner.own_role() != crate::core::Role::Full {
                    return Err(Error::InvalidConfig("A Full device is required".into()));
                }
                inner.resume_staged_pack_publication()?;
                inner.flush_all_published_remote_packs_batch()?;
                inner.flush_pending_records()?;
            }
            self.flush_full_storage_all()
        })
    }

    /// Discard an unshared preparation after its owner publishes abandonment.
    pub fn cancel_remote_pack_upload(&self, prepared: &PreparedRemotePack) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let key = ready_key(prepared.prepared.pack_id.slot());
            let reservation = {
                let tx = inner.db.read()?;
                let Some(actual) = tx.get_sealed::<Catalogue>(Table::Settings, &key)? else {
                    return Ok(());
                };
                if validate_prepared(&tx, inner.device_id, actual.0)? != *prepared {
                    return Err(Error::Corrupted("Remote preparation changed".into()));
                }
                let reservation = crate::core::storage::pack_slots::reservation(
                    &tx,
                    inner.device_id,
                    prepared.prepared.pack_id.slot(),
                )?;
                let queued_publication = crate::core::storage::pending::load(&tx, inner.device_id)?
                    .records
                    .iter()
                    .any(|record| matches!(record, IndexRecord::PackLocator(locator) if locator.pack.pack_id() == Some(prepared.prepared.pack_id)));
                if queued_publication || crate::core::storage::pack_slots::state(&tx, reservation)? == 2 {
                    return Err(Error::InvalidConfig(
                        "A published remote pack cannot be cancelled".into(),
                    ));
                }
                reservation
            };
            let tx = inner.db.write()?;
            if crate::core::storage::pack_slots::state(&tx, reservation)? == 1 {
                crate::core::storage::pack_slots::abandon_local(&tx, reservation)?;
            }
            remove_preparation(&tx, prepared.prepared.pack_id.slot())?;
            tx.commit()?;
            let directory = match spool(&self.path, false) {
                Ok(directory) => directory,
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            match directory.remove(&spool_name(prepared.prepared.pack_id.slot())) {
                Ok(()) => (),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
            directory.sync()
        })
    }

    /// Forget a damaged retry when its published object and required units
    /// could not be recovered. Its signed catalogue still records the loss.
    #[cfg(feature = "sync")]
    pub(crate) fn discard_lost_published_staged_pack(
        &self,
        prepared: &PreparedRemotePack,
        missing: &std::collections::BTreeSet<[u8; 32]>,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let identity = prepared.prepared.pack_id;
            let tx = inner.db.read()?;
            let Some(actual) =
                tx.get_sealed::<Catalogue>(Table::Settings, &ready_key(identity.slot()))?
            else {
                return Ok(());
            };
            if validate_prepared(&tx, inner.device_id, actual.0)? != *prepared {
                return Err(Error::Corrupted("Remote preparation changed".into()));
            }
            if crate::core::storage::pack_slots::publication(&tx, identity)?
                .is_none_or(|(_, _, _, active)| !active)
                || !self.remote_pack_spool_is_damaged(prepared)?
            {
                return Err(Error::Locked("The lost remote preparation changed".into()));
            }
            drop(tx);
            let tx = inner.db.write()?;
            for (hash, _, length) in &prepared.locator.units() {
                if missing.contains(hash) {
                    tx.put_sealed(Table::Settings, &lost_staged_unit_key(hash), length)?;
                }
            }
            remove_preparation(&tx, identity.slot())?;
            tx.commit()?;
            remove_full_storage_spool(&self.path, identity.slot())?;
            inner.staging_space.changed();
            Ok(())
        })
    }

    /// Feed a previously lost unit into the ordinary staged producer when a
    /// verified source reappears. The signed pack that vanished is preserved.
    #[cfg(feature = "sync")]
    pub(crate) fn recover_lost_staged_unit(&self, hash: &[u8; 32]) -> Result<bool> {
        let key = lost_staged_unit_key(hash);
        let length = self
            .lock_inner()?
            .db
            .read()?
            .get_sealed::<u64>(Table::Settings, &key)?;
        let Some(length) = length else {
            return Ok(false);
        };
        let bytes = match self.ciphertext_for_pack_repair(hash, length) {
            Ok(Some(bytes)) => bytes,
            Ok(None) | Err(Error::ContentUnavailable | Error::NetworkError(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        match self.append_remote_pack_unit(*hash, &bytes) {
            Ok(_) => (),
            Err(Error::StorageFull) => return Ok(false),
            Err(error) => return Err(error),
        }
        self.flush_repair_pack()?;
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        tx.remove_raw(Table::Settings, &key)?;
        tx.commit()?;
        Ok(true)
    }

    /// Drop a damaged local retry once durable replacements cover its units.
    pub fn replace_damaged_staged_pack(
        &self,
        prepared: &PreparedRemotePack,
        replacements: &[PreparedRemotePack],
    ) -> Result<()> {
        // Verify durable bytes before acquiring the transaction that removes the old
        // spool. An already uploaded replacement is not accepted as a local receipt.
        let mut covered = std::collections::BTreeSet::new();
        for replacement in replacements {
            if replacement.prepared.pack_id == prepared.prepared.pack_id {
                return Err(Error::InvalidConfig(
                    "Replacement must have a new pack identity".into(),
                ));
            }
            self.prepared_remote_pack_bytes(replacement)?;
            covered.extend(
                replacement
                    .locator
                    .units()
                    .iter()
                    .map(|(hash, _, length)| (*hash, *length)),
            );
        }
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let hashes: Vec<_> = prepared
                .locator
                .units()
                .iter()
                .map(|(hash, _, _)| *hash)
                .collect();
            let required = super::content_sources::unretired_units_locked(&inner, &hashes)?;
            if prepared.locator.units().iter().any(|(hash, _, length)| {
                required.contains(hash) && !covered.contains(&(*hash, *length))
            }) {
                return Err(Error::InvalidConfig(
                    "Replacement preparations omit frozen units".into(),
                ));
            }
            {
                let tx = inner.db.read()?;
                let actual = tx
                    .get_sealed::<Catalogue>(
                        Table::Settings,
                        &ready_key(prepared.prepared.pack_id.slot()),
                    )?
                    .ok_or(Error::Aborted)?;
                if validate_prepared(&tx, inner.device_id, actual.0)? != *prepared {
                    return Err(Error::Corrupted("Remote preparation changed".into()));
                }
                for replacement in replacements {
                    let actual = tx
                        .get_sealed::<Catalogue>(
                            Table::Settings,
                            &ready_key(replacement.prepared.pack_id.slot()),
                        )?
                        .ok_or(Error::Aborted)?;
                    if validate_prepared(&tx, inner.device_id, actual.0)? != *replacement {
                        return Err(Error::Corrupted("Replacement preparation changed".into()));
                    }
                }
            }
            let queued_publication = crate::core::storage::pending::load(&inner.db.read()?, inner.device_id)?
                .records
                .iter()
                .any(|record| matches!(record, IndexRecord::PackLocator(locator) if locator.pack.pack_id() == Some(prepared.prepared.pack_id)));
            let tx = inner.db.write()?;
            if !queued_publication
                && crate::core::storage::pack_slots::publication(&tx, prepared.prepared.pack_id)?
                    .is_none()
            {
                let reservation = crate::core::storage::pack_slots::reservation(
                    &tx,
                    inner.device_id,
                    prepared.prepared.pack_id.slot(),
                )?;
                crate::core::storage::pack_slots::abandon_local(&tx, reservation)?;
            }
            remove_preparation(&tx, prepared.prepared.pack_id.slot())?;
            tx.commit()?;
            let directory = match spool(&self.path, false) {
                Ok(directory) => directory,
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            match directory.remove(&spool_name(prepared.prepared.pack_id.slot())) {
                Ok(()) => (),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
            directory.sync()
        })
    }

    /// Add a verified unit to this device's producer, retained across sync rounds.
    pub fn append_remote_pack_unit(
        &self,
        hash: [u8; 32],
        bytes: &[u8],
    ) -> Result<Vec<PreparedRemotePack>> {
        self.append_repair_units(&[(hash, bytes)])
    }

    /// Seal verified reclamation units with the ordinary packing rule for one file.
    pub fn prepare_reclamation_file_units(
        &self,
        file: FileId,
        units: Vec<([u8; 32], Vec<u8>)>,
    ) -> Result<()> {
        if units.is_empty() {
            return Ok(());
        }
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut inner = self.lock_inner()?;
            if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
                return Err(Error::InvalidConfig(
                    "Revoked device cannot prepare packs".into(),
                ));
            }
            let mut builder = WritePackBuilder::new(
                self.path.clone(),
                inner.staging_space.clone(),
                inner.write_options.remote_packs,
                false,
            );
            let needed = units.iter().map(|(hash, _)| *hash).collect();
            let keys = inner.subtree_unit_keys(crate::core::index::SubtreeId::ROOT)?;
            for (hash, ciphertext) in units {
                let encryption = validate_remote_unit(&keys, &hash, &ciphertext)?;
                builder.add(hash, encryption, ciphertext)?;
            }
            let batch = builder.prepare(&inner, file, &needed, false)?;
            let names: Vec<_> = batch.packs.iter().map(|pack| pack.name.clone()).collect();
            let result = (|| {
                let tx = inner.db.write()?;
                batch.record(&tx)?;
                tx.commit()
            })();
            batch.finish(&mut inner, result.is_ok())?;
            result?;
            for name in names {
                inner.flush_remote_pack_key(&name)?;
            }
            Ok(())
        })
    }

    pub(super) fn append_repair_units(
        &self,
        units: &[([u8; 32], &[u8])],
    ) -> Result<Vec<PreparedRemotePack>> {
        if units.is_empty() {
            return Ok(Vec::new());
        }
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut inner = self.lock_inner()?;
            let keys = inner.subtree_unit_keys(crate::core::index::SubtreeId::ROOT)?;
            let units = units
                .iter()
                .map(|(hash, bytes)| Ok((*hash, validate_remote_unit(&keys, hash, bytes)?, *bytes)))
                .collect::<Result<Vec<UnitBytes<'_>>>>()?;
            let units = units.as_slice();
            if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
                return Err(Error::InvalidConfig(
                    "Revoked device cannot prepare packs".into(),
                ));
            }
            let options = inner.write_options.remote_packs;
            let len = units
                .iter()
                .map(|(_, _, bytes)| bytes.len() as u64)
                .sum::<u64>();
            let _reservation = inner.staging_space.reserve(len, false)?;
            let mut finished = Vec::new();
            let tail = PackTail::Repair;
            if let Some(key) = inner
                .remote_packs
                .values()
                .find(|pack| pack.tail == tail && inner.pack_delay_ms(pack) == 0)
                .map(|pack| pack.name.clone())
                && let Some(prepared) = inner.flush_remote_pack_key(&key)?
            {
                finished.push(prepared);
            }
            if !fresh_pack_admits(units) {
                return Err(Error::InvalidConfig(
                    "Repair units exceed what one pack may hold".into(),
                ));
            }
            if len > options.pack_small_unit_max_bytes {
                let mut open = inner.new_remote_pack(&self.path, tail)?;
                open.append(units)?;
                let prepared = persist_remote_pack_direct(&inner.db, inner.device_id, &open)?;
                if open.publishes_on_seal() {
                    inner.publish_new_staged_pack(&prepared)?;
                }
                finished.push(prepared);
                return Ok(finished);
            }
            let mut key = inner.appendable_pack_key(tail);
            if let Some(existing) = key.as_ref().filter(|key| {
                inner.remote_packs.get(*key).is_some_and(|open| {
                    open.length_bytes + len > options.pack_max_bytes || !open.admits(units)
                })
            }) {
                if let Some(prepared) = inner.flush_remote_pack_key(existing)? {
                    finished.push(prepared);
                }
                key = None;
            }
            let key = if let Some(key) = key {
                key
            } else {
                while inner.remote_packs.len() >= MAX_OPEN_PACKS
                    || (inner.total_remote_pack_bytes() + len > MAX_TOTAL_OPEN_PACK_BYTES
                        && !inner.remote_packs.is_empty())
                {
                    if inner.flush_remote_pack(true)?.is_none() {
                        break;
                    }
                }
                let open = inner.new_remote_pack(&self.path, tail)?;
                let key = open.name.clone();
                inner.remote_packs.insert(key.clone(), open);
                key
            };
            let now_ms = inner.clock.now_ms();
            let db = inner.db.clone();
            let open = inner.remote_packs.get_mut(&key).ok_or(Error::Aborted)?;
            if let Err(error) = open.append_committed(&db, now_ms, units) {
                if open.length_bytes == 0 {
                    inner.remote_packs.remove(&key);
                }
                return Err(error);
            }
            if open.length_bytes >= options.pack_target_bytes
                || open.locator.is_full(open.length_bytes)
            {
                if let Some(prepared) = inner.flush_remote_pack_key(&key)? {
                    finished.push(prepared);
                }
            }
            Ok(finished)
        })
    }

    /// Flush only an expired tail, or force a publication barrier explicitly.
    pub fn flush_remote_pack(&self, force: bool) -> Result<Option<PreparedRemotePack>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let (pack, mirror) = {
                let mut inner = self.lock_inner()?;
                let pack = inner.flush_remote_pack(force)?;
                if force && inner.full_storage_pending {
                    inner.flush_pending_records()?;
                }
                (pack, inner.full_storage_pending)
            };
            if mirror {
                self.flush_full_storage()?;
            }
            Ok(pack)
        })
    }

    pub(super) fn ready_full_storage_packs_limited(
        &self,
        limit: usize,
    ) -> Result<Vec<PreparedRemotePack>> {
        let inner = self.lock_inner()?;
        ensure_full_pending_index(&inner.db, inner.device_id)?;
        full_storage_packs(&inner.db.read()?, inner.device_id, limit)
    }

    /// Seal the current repair pack.
    pub fn flush_repair_pack(&self) -> Result<Option<PreparedRemotePack>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut inner = self.lock_inner()?;
            let Some(key) = inner.appendable_pack_key(PackTail::Repair) else {
                return Ok(None);
            };
            inner.flush_remote_pack_key(&key)
        })
    }

    /// Monotonic delay for scheduling the producer's next age boundary.
    pub fn remote_pack_flush_delay_ms(&self) -> Result<Option<u64>> {
        Ok(self.lock_inner()?.remote_pack_delay_ms())
    }

    /// Whether a unit already waits in the open cross-round producer.
    pub fn remote_pack_contains(&self, hash: &[u8; 32]) -> Result<bool> {
        Ok(self.lock_inner()?.open_remote_pack_contains(hash))
    }

    /// When an open publishing pack holds `hash`, seal every open publishing
    /// pack: content confirmation is waiting for them (confirmation
    /// backpressure), so none is left to its idle bound. The next sync round
    /// uploads them. Returns whether any pack was sealed.
    pub fn seal_open_remote_packs_for(&self, hash: &[u8; 32]) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut inner = self.lock_inner()?;
            if !inner.remote_packs.values().any(|pack| {
                pack.publishes_on_seal() && pack.units.iter().any(|(unit, _, _, _)| unit == hash)
            }) {
                return Ok(false);
            }
            inner.resume_staged_pack_publication()?;
            while let Some(key) = inner
                .remote_packs
                .values()
                .filter(|pack| pack.publishes_on_seal())
                .min_by_key(|pack| pack.updated)
                .map(|pack| pack.name.clone())
            {
                inner.flush_remote_pack_key(&key)?;
            }
            Ok(true)
        })
    }

    /// Offer packs that full storage held before `store` was configured.
    /// While fewer than a bound of preparations wait, the next catalogue
    /// keys after the store's cursor become ordinary preparations for each
    /// own, published pack the store has not confirmed; the cursor advances
    /// in the same commit and goes at the end of the catalogue. Upload,
    /// confirmation and release then follow the staging path.
    pub fn backfill_store_preparations(&self, store: &StoreId) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let Some(cursor) = tx.get_sealed::<Vec<u8>>(Table::Settings, &backfill_key(store))? else {
            return Ok(());
        };
        let mut after = if cursor.is_empty() {
            None
        } else {
            Some(crate::core::PackId::from_bytes(&cursor)?)
        };
        let end = [READY_PREFIX, &[255; 9]].concat();
        let waiting = tx
            .range_raw(
                Table::Settings,
                READY_PREFIX,
                Some(&end),
                BACKFILL_OUTSTANDING,
            )?
            .len();
        let mut room = BACKFILL_OUTSTANDING.saturating_sub(waiting);
        if room == 0 {
            return Ok(());
        }
        let page = super::full_storage::catalogue_page(&tx, after, BACKFILL_PAGE)?;
        let mut offered = Vec::new();
        let mut read = 0;
        for pack in &page {
            if room == 0 {
                break;
            }
            read += 1;
            after = Some(*pack);
            if pack.owner() != inner.device_id
                || tx
                    .get_raw(Table::Settings, &ready_key(pack.slot()))?
                    .is_some()
                || has_store_confirmation(&tx, store, *pack)?
                || !crate::core::storage::pack_slots::publication(&tx, *pack)?
                    .is_some_and(|(_, _, _, active)| active)
            {
                continue;
            }
            let locator = super::full_storage::catalogue(&tx, *pack)?
                .ok_or_else(|| Error::Corrupted("Full storage catalogue vanished".into()))?;
            offered.push((pack.slot(), locator));
            room -= 1;
        }
        let finished = read == page.len() && page.len() < BACKFILL_PAGE;
        drop(tx);
        let tx = inner.db.write()?;
        for (slot, locator) in offered {
            tx.put_sealed(Table::Settings, &ready_key(slot), &Catalogue(locator))?;
        }
        if finished {
            end_store_backfill(&tx, store)?;
        } else {
            let cursor = after
                .map(|pack| pack.to_bytes().to_vec())
                .unwrap_or_default();
            tx.put_sealed(Table::Settings, &backfill_key(store), &cursor)?;
        }
        tx.commit()
    }

    /// One bounded page of final-byte preparations not yet confirmed by a store.
    pub fn pending_remote_packs(&self, limit: usize) -> Result<Vec<PreparedRemotePack>> {
        if !(1..=MAX_OPEN_PACKS).contains(&limit) {
            return Err(Error::InvalidConfig(format!(
                "Remote preparation page must be in 1..={MAX_OPEN_PACKS}"
            )));
        }
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let end = [READY_PREFIX, &[255; 9]].concat();
        tx.range_raw(Table::Settings, READY_PREFIX, Some(&end), limit)?
            .into_iter()
            .map(|(key, _)| {
                if key.len() != READY_PREFIX.len() + 8 {
                    return Err(Error::Corrupted("Remote preparation key differs".into()));
                }
                let catalogue = tx
                    .get_sealed::<Catalogue>(Table::Settings, &key)?
                    .ok_or(Error::Aborted)?;
                let prepared = validate_prepared(&tx, inner.device_id, catalogue.0)?;
                if key != ready_key(prepared.prepared.pack_id.slot()) {
                    return Err(Error::Corrupted("Remote preparation slot differs".into()));
                }
                Ok(prepared)
            })
            .collect()
    }

    /// Whether a pack has a local staging preparation waiting for transfer.
    pub fn pack_waits_in_staging(&self, name: ObjectName) -> Result<bool> {
        let inner = self.lock_inner()?;
        let Some(pack) = name
            .pack_id()
            .filter(|pack| pack.owner() == inner.device_id)
        else {
            return Ok(false);
        };
        Ok(inner
            .db
            .read()?
            .get_sealed::<Catalogue>(Table::Settings, &ready_key(pack.slot()))?
            .is_some_and(|catalogue| catalogue.0.pack == name))
    }

    /// A bounded result page of staging packs this store has yet to confirm.
    /// Scanning stays bounded in memory even when other stores have many ready packs.
    pub fn pending_remote_packs_for_store(
        &self,
        store: StoreId,
        limit: usize,
    ) -> Result<Vec<PreparedRemotePack>> {
        if !(1..=MAX_OPEN_PACKS).contains(&limit) {
            return Err(Error::InvalidConfig(format!(
                "Remote preparation page must be in 1..={MAX_OPEN_PACKS}"
            )));
        }
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let end = [READY_PREFIX, &[255; 9]].concat();
        let mut after = READY_PREFIX.to_vec();
        let mut result = Vec::new();
        loop {
            let rows = tx.range_raw(Table::Settings, &after, Some(&end), 64)?;
            if rows.is_empty() {
                break;
            }
            for (key, _) in &rows {
                if key.len() != READY_PREFIX.len() + 8 {
                    return Err(Error::Corrupted("Remote preparation key differs".into()));
                }
                let catalogue = tx
                    .get_sealed::<Catalogue>(Table::Settings, key)?
                    .ok_or(Error::Aborted)?;
                let prepared = validate_prepared(&tx, inner.device_id, catalogue.0)?;
                if !has_store_confirmation(&tx, &store, prepared.prepared.pack_id)?
                    && !matches!(
                        crate::core::storage::pack_slots::publication(
                            &tx,
                            prepared.prepared.pack_id,
                        )?,
                        Some((_, _, _, false))
                    )
                {
                    result.push(prepared);
                    if result.len() == limit {
                        return Ok(result);
                    }
                }
            }
            after = rows.last().ok_or(Error::Aborted)?.0.clone();
            after.push(0);
        }
        Ok(result)
    }

    /// Read exact immutable bytes for an upload retry; no plaintext or key is exported.
    pub fn prepared_remote_pack_bytes(&self, prepared: &PreparedRemotePack) -> Result<Vec<u8>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let actual = tx
            .get_sealed::<Catalogue>(
                Table::Settings,
                &ready_key(prepared.prepared.pack_id.slot()),
            )?
            .ok_or(Error::Aborted)?;
        if validate_prepared(&tx, inner.device_id, actual.0)? != *prepared {
            return Err(Error::Corrupted("Remote preparation changed".into()));
        }
        let mut file = match open_staged_spool(&self.path, prepared.prepared.pack_id) {
            Ok(file) => file,
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                if let Some(bytes) = super::full_storage::transfer_bytes(&tx, prepared)? {
                    return Ok(bytes);
                }
                return inner
                    .cas
                    .cached_pack_for_transfer(&prepared.locator)?
                    .ok_or(Error::Io(error));
            }
            Err(error) => return Err(error),
        };
        if file.metadata()?.len() != prepared.prepared.pack_id.length_bytes() {
            return Err(Error::Corrupted(
                "Prepared remote pack length differs".into(),
            ));
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(prepared.prepared.pack_id.length_bytes() + 1)
            .read_to_end(&mut bytes)?;
        if !prepared.locator.pack.matches_payload(&bytes) {
            return Err(Error::Corrupted(
                "Prepared remote ciphertext differs".into(),
            ));
        }
        Ok(bytes)
    }

    /// Read or fetch a unit without consulting the damaged staging pack.
    #[cfg(feature = "sync")]
    pub fn ciphertext_for_pack_repair(
        &self,
        hash: &[u8; 32],
        length: u64,
    ) -> Result<Option<Vec<u8>>> {
        let cas = self.lock_inner()?.cas.clone();
        cas.get_chunk_for_pack_repair(hash, length)
    }

    /// Restore a damaged staged pack at its exact immutable identity.
    #[cfg(feature = "sync")]
    pub fn restore_prepared_pack_bytes(
        &self,
        prepared: &PreparedRemotePack,
        units: &[([u8; 32], Vec<u8>)],
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let slot = prepared.prepared.pack_id.slot();
        let catalogue = tx
            .get_sealed::<Catalogue>(Table::Settings, &ready_key(slot))?
            .ok_or(Error::Aborted)?;
        if validate_prepared(&tx, inner.device_id, catalogue.0)? != *prepared {
            return Err(Error::Corrupted(
                "Remote preparation changed during repair".into(),
            ));
        }
        let bytes_by_hash = units
            .iter()
            .map(|(hash, bytes)| (hash, bytes))
            .collect::<BTreeMap<_, _>>();
        let mut bytes = vec![0; prepared.prepared.pack_id.length_bytes() as usize];
        for (hash, offset, length) in &prepared.locator.units() {
            let unit = bytes_by_hash
                .get(hash)
                .filter(|unit| unit.len() as u64 == *length)
                .ok_or_else(|| {
                    Error::Corrupted("Repair does not cover the complete staged pack".into())
                })?;
            let end = offset.checked_add(*length).ok_or(Error::Aborted)?;
            bytes
                .get_mut(*offset as usize..end as usize)
                .ok_or_else(|| Error::Corrupted("Repair range exceeds the staged pack".into()))?
                .copy_from_slice(unit);
        }
        if !prepared.locator.pack.matches_payload(&bytes) {
            return Err(Error::Corrupted("Repaired staged pack hash differs".into()));
        }
        let _reservation = inner
            .staging_space
            .reserve(prepared.prepared.pack_id.length_bytes(), false)?;
        let repair = OpenPack::new(&self.path, PackTail::Repair, inner.staging_space.clone())?;
        let mut file = repair.directory.open_file(&repair.name, false)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        repair.directory.replace(&repair.name, &spool_name(slot))?;
        repair.directory.sync()
    }

    /// Check a preparation's local spool bytes without treating metadata failures as damage.
    pub fn prepared_remote_pack_is_damaged(&self, prepared: &PreparedRemotePack) -> Result<bool> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let actual = tx
            .get_sealed::<Catalogue>(
                Table::Settings,
                &ready_key(prepared.prepared.pack_id.slot()),
            )?
            .ok_or(Error::Aborted)?;
        if validate_prepared(&tx, inner.device_id, actual.0)? != *prepared {
            return Err(Error::Corrupted("Remote preparation changed".into()));
        }
        self.remote_pack_spool_is_damaged(prepared)
    }

    fn remote_pack_spool_is_damaged(&self, prepared: &PreparedRemotePack) -> Result<bool> {
        let mut file = match spool(&self.path, false).and_then(|directory| {
            directory.open_file(&spool_name(prepared.prepared.pack_id.slot()), false)
        }) {
            Ok(file) => file,
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        if file.metadata()?.len() != prepared.prepared.pack_id.length_bytes() {
            return Ok(true);
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(prepared.prepared.pack_id.length_bytes() + 1)
            .read_to_end(&mut bytes)?;
        Ok(!prepared.locator.pack.matches_payload(&bytes))
    }

    #[cfg(feature = "sync")]
    pub(crate) fn settle_configured_staging(&self) -> Result<()> {
        let mut inner = self.lock_inner()?;
        if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
            return Ok(());
        }
        let mut stores: Vec<_> = inner
            .db
            .local_stores()?
            .into_iter()
            .map(|store| store.id)
            .collect();
        stores.sort_unstable();
        let Some(store) = stores.first() else {
            return inner.settle_staging_without_store();
        };
        let keep_full_staging = inner.own_role() == crate::core::Role::Full;
        let scope: Vec<_> = std::iter::once(u8::from(keep_full_staging))
            .chain(stores.iter().flat_map(|store| store.0))
            .collect();
        let tx = inner.db.read()?;
        if tx
            .get_sealed::<Vec<u8>>(Table::Settings, SETTLED_STORES)?
            .as_ref()
            == Some(&scope)
        {
            return Ok(());
        }
        let mut candidates = Vec::new();
        let end = [READY_PREFIX, &[255; 9]].concat();
        tx.visit_sealed::<Catalogue>(Table::Settings, READY_PREFIX, Some(&end), |_, row| {
            let prepared = validate_prepared(&tx, inner.device_id, row.0)?;
            let identity = prepared.prepared.pack_id;
            if has_store_confirmation(&tx, store, identity)?
                && crate::core::storage::pack_slots::publication(&tx, identity)?
                    .is_some_and(|(_, _, _, active)| active)
            {
                candidates.push(prepared);
            }
            Ok(())
        })?;
        drop(tx);
        let write = inner.db.write()?;
        let mut completed = Vec::new();
        for prepared in candidates {
            if stage_remote_pack_completion(
                &write,
                inner.device_id,
                &prepared,
                store,
                &stores,
                keep_full_staging,
                None,
            )? {
                completed.push(prepared);
            }
        }
        write.put_sealed(Table::Settings, SETTLED_STORES, &scope)?;
        write.commit()?;
        if !completed.is_empty() {
            let cas = inner.cas.clone();
            let space = inner.staging_space.clone();
            drop(inner);
            cache_completed_spools(&self.path, &cas, &completed)?;
            space.transferred();
        }
        Ok(())
    }

    /// Retire the local retry spool only after exact positive store confirmation.
    pub fn complete_remote_pack_upload(
        &self,
        prepared: &PreparedRemotePack,
        store: &StoreId,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            self.complete_remote_pack_upload_body(prepared, store)
        })
    }

    fn complete_remote_pack_upload_body(
        &self,
        prepared: &PreparedRemotePack,
        store: &StoreId,
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
            return Err(Error::PermissionDenied(
                "Revoked device keeps staged packs".into(),
            ));
        }
        let required_stores = inner
            .db
            .local_stores()?
            .into_iter()
            .map(|store| store.id)
            .collect::<Vec<_>>();
        let keep_full_staging = inner.own_role() == crate::core::Role::Full;
        let tx = inner.db.write()?;
        if stage_remote_pack_completion(
            &tx,
            inner.device_id,
            prepared,
            store,
            &required_stores,
            keep_full_staging,
            None,
        )? {
            tx.commit()?;
        } else {
            return Ok(());
        }
        let space = inner.staging_space.clone();
        let cas = inner.cas.clone();
        drop(inner);
        cache_completed_spools(&self.path, &cas, std::slice::from_ref(prepared))?;
        space.transferred();
        Ok(())
    }

    /// After every replica's durable PUT, publish slots, record store possession
    /// and complete this batch in one Immediate transaction. Remove retry bytes
    /// only after that transaction succeeds.
    pub fn publish_remote_pack_uploads(
        &self,
        store: &StoreId,
        packs: &[PreparedRemotePack],
    ) -> Result<()> {
        if packs.is_empty() {
            return Ok(());
        }
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut inner = self.lock_inner()?;
            if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
                return Err(Error::PermissionDenied(
                    "Revoked device keeps staged packs".into(),
                ));
            }
            let mut records = Vec::new();
            let mut seen = HashSet::new();
            for pack in packs {
                if !seen.insert(pack.prepared.pack_id) {
                    continue;
                }
                if let Some(slot) = super::pack_slots::slot_publication_records(
                    &inner,
                    pack.prepared,
                    vec![pack.locator.clone()],
                )? {
                    records.extend(slot);
                }
            }
            let own = inner.device_id;
            let names = packs
                .iter()
                .map(|pack| pack.locator.pack)
                .collect::<Vec<_>>();
            let required_stores = inner
                .db
                .local_stores()?
                .into_iter()
                .map(|store| store.id)
                .collect::<Vec<_>>();
            let keep_full_staging = inner.own_role() == crate::core::Role::Full;
            let mut completed = Vec::new();
            let mut complete = |tx: &WriteTx<'_>| -> Result<()> {
                super::content_sources::stage_store_packs(tx, store, &names)?;
                let mut pending = BTreeMap::new();
                for record in crate::core::storage::pending::load(tx, own)?.records {
                    if let IndexRecord::PackLocator(locator) = record
                        && let Some(pack_id) = locator.pack.pack_id()
                    {
                        let root =
                            crate::core::storage::checkpoint_pack::locator_root(pack_id, &locator)?;
                        pending.insert(pack_id, root);
                    }
                }
                for pack in packs {
                    if pending.get(&pack.prepared.pack_id) == Some(&pack.prepared.units_root) {
                        let intern =
                            crate::core::storage::pack_slots::intern_id(tx, pack.prepared.pack_id)?
                                .ok_or_else(|| {
                                    Error::Corrupted("Pending pack identity is missing".into())
                                })?;
                        tx.install_pack_catalogue(intern, &pack.locator)?;
                    }
                    if stage_remote_pack_completion(
                        tx,
                        own,
                        pack,
                        store,
                        &required_stores,
                        keep_full_staging,
                        Some(&pending),
                    )? {
                        completed.push(pack.clone());
                    }
                }
                #[cfg(test)]
                super::pending::crash_checkpoint("before_remote_pack_commit");
                Ok(())
            };
            let epoch = inner.current_epoch;
            inner.commit_with_preparation(
                records,
                None,
                epoch,
                &[],
                || {},
                CommitPreparation::AtomicLocal(&mut complete),
            )?;
            if keep_full_staging {
                inner.restore_full_storage_pending()?;
                if inner.full_storage_pending {
                    inner.publisher_signal.request();
                }
            }
            #[cfg(test)]
            super::pending::crash_checkpoint("after_remote_pack_commit");
            let space = inner.staging_space.clone();
            let cas = inner.cas.clone();
            drop(inner);
            if !completed.is_empty() {
                cache_completed_spools(&self.path, &cas, &completed)?;
                space.transferred();
            }
            #[cfg(test)]
            super::pending::crash_checkpoint("after_remote_spool_remove");
            Ok(())
        })
    }
}

#[cfg(test)]
mod placement_tests {
    use super::*;
    use crate::core::index::MAX_PACK_UNITS;

    #[test]
    fn a_long_streamed_write_holds_one_spool_directory_handle() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        let path = root.path().join("vault");
        let mut builder = WritePackBuilder::new(
            path.clone(),
            StagingSpace::new(&path),
            RemotePackOptions::default(),
            false,
        );
        let unit = vec![7u8; MIN_PACK_BYTES as usize + 1];
        for index in 0u8..4 {
            let mut bytes = unit.clone();
            bytes[0] = index;
            builder.add(
                *blake3::hash(&bytes).as_bytes(),
                crate::core::index::UnitEncryption::TEST,
                bytes,
            )?;
        }
        assert_eq!(builder.packs.len(), 4);
        let first = &builder.packs[0].directory;
        assert!(
            builder
                .packs
                .iter()
                .all(|pack| Arc::ptr_eq(&pack.directory, first))
        );
        assert_eq!(Arc::strong_count(first), 4);
        drop(builder);
        drop(vault);
        Ok(())
    }

    fn prepare_batch(vault: &Vault) -> Result<Vec<PreparedRemotePack>> {
        let mut packs = Vec::new();
        for index in 0..3 {
            let path = format!("object-{index}");
            vault.write_file(&path, &[42 + index; 32])?;
            let hash = vault.content_units(&path)?[0];
            let bytes = vault.get_cached_ciphertext(&hash)?.ok_or(Error::Aborted)?;
            assert!(vault.append_remote_pack_unit(hash, &bytes)?.is_empty());
            packs.push(vault.flush_repair_pack()?.ok_or(Error::Aborted)?);
        }
        Ok(packs)
    }

    fn ready_rows(vault: &Vault) -> Result<usize> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        let end = [READY_PREFIX, &[255; 9]].concat();
        Ok(tx
            .range_raw(Table::Settings, READY_PREFIX, Some(&end), usize::MAX)?
            .len())
    }

    #[test]
    fn a_store_added_later_is_offered_every_held_pack_once_within_the_bound() -> Result<()> {
        use crate::core::storage::{StoreConfig, StoreLocation};

        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        vault.set_role(crate::core::Role::Full)?;
        vault.lock_inner()?.publisher_signal.stop();
        let mut written = std::collections::BTreeSet::new();
        for index in 0..10 {
            let key = format!("before/{index}");
            vault.put_object(key.as_bytes(), key.as_bytes())?;
            let pack = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
            written.insert(pack.prepared.pack_id);
        }
        assert_eq!(ready_rows(&vault)?, 0);

        let store = StoreId([5; 16]);
        let path = root.path().join("store");
        std::fs::create_dir(&path)?;
        vault.add_store(StoreConfig::new(
            store,
            StoreLocation::Directory {
                path,
                cloud_folder: false,
            },
        ))?;
        let pending = |vault: &Vault| -> Result<bool> {
            let inner = vault.lock_inner()?;
            store_backfill_pending(&inner.db.read()?, &store)
        };
        assert!(pending(&vault)?);
        assert!(
            vault
                .plan_store_reclamation(&store, &Default::default(), false)?
                .is_none()
        );

        // Each round offers at most the bound; the store confirms what it got.
        let mut offered = std::collections::BTreeSet::new();
        let mut rounds = 0;
        while pending(&vault)? || !vault.pending_remote_packs_for_store(store, 8)?.is_empty() {
            rounds += 1;
            assert!(rounds < 20, "the backfill does not finish");
            vault.backfill_store_preparations(&store)?;
            assert!(ready_rows(&vault)? <= BACKFILL_OUTSTANDING);
            for prepared in vault.pending_remote_packs_for_store(store, 8)? {
                assert!(offered.insert(prepared.prepared.pack_id), "offered twice");
                let bytes = vault.prepared_remote_pack_bytes(&prepared)?;
                assert!(prepared.locator.pack.matches_payload(&bytes));
                vault.mark_store_packs(&store, &[prepared.locator.pack])?;
                vault.complete_remote_pack_upload(&prepared, &store)?;
            }
        }
        assert_eq!(offered, written);
        assert_eq!(ready_rows(&vault)?, 0);
        assert!(!pending(&vault)?);

        // A pack written now waits on the ordinary path; nothing is offered
        // again from before.
        vault.put_object(b"after", b"after")?;
        let late = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        vault.backfill_store_preparations(&store)?;
        let next = vault.pending_remote_packs_for_store(store, 8)?;
        assert_eq!(
            next.iter()
                .map(|pack| pack.prepared.pack_id)
                .collect::<Vec<_>>(),
            vec![late.prepared.pack_id]
        );
        Ok(())
    }

    #[test]
    fn full_without_store_keeps_no_preparation_and_releases_old_ones() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Full)?;
        vault.lock_inner()?.publisher_signal.stop();
        let mut last = None;
        for count in [1, 17] {
            for index in 0..count {
                let key = format!("batch-{count}/object-{index}");
                vault.put_object(key.as_bytes(), key.as_bytes())?;
                last = vault.flush_remote_pack(true)?;
            }
            assert_eq!(ready_rows(&vault)?, 0);
        }

        // Rows an earlier version kept are released once the empty store set
        // is settled, which happens when the vault opens.
        let kept = last.ok_or(Error::Aborted)?;
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.put_sealed(
                Table::Settings,
                &ready_key(kept.prepared.pack_id.slot()),
                &Catalogue(kept.locator.clone()),
            )?;
            tx.remove_raw(Table::Settings, SETTLED_STORES)?;
            tx.commit()?;
        }
        assert_eq!(ready_rows(&vault)?, 1);
        vault.close()?;
        let vault = Vault::open(root.path(), "pw")?;
        assert_eq!(ready_rows(&vault)?, 0);
        // The pack itself is still readable from full storage.
        assert_eq!(
            vault.get_object(b"batch-17/object-16")?,
            b"batch-17/object-16"
        );
        Ok(())
    }

    #[test]
    fn full_storage_ready_work_excludes_confirmed_history() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Full)?;
        vault.lock_inner()?.publisher_signal.stop();
        for count in [1, 17] {
            for index in 0..count {
                let path = format!("batch-{count}/object-{index}");
                vault.write_file(&path, path.as_bytes())?;
                let pack = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
                assert!(super::super::full_storage::confirmed(
                    &vault.lock_inner()?.db.read()?,
                    pack.prepared.pack_id,
                )?);
            }
            vault.lock_inner()?.full_storage_pending = true;
            FULL_READY_ROWS_VISITED.with(|visited| visited.set(0));
            vault.flush_full_storage()?;
            assert!(!vault.lock_inner()?.full_storage_pending);
            assert_eq!(FULL_READY_ROWS_VISITED.with(|visited| visited.get()), 0);
        }
        vault.close()?;

        FULL_READY_ROWS_VISITED.with(|visited| visited.set(0));
        let vault = Vault::open(root.path(), "pw")?;
        {
            let mut inner = vault.lock_inner()?;
            // Opening schedules a metadata mirror even without pending packs.
            inner.full_storage_pending = false;
            inner.restore_full_storage_pending()?;
            assert!(!inner.full_storage_pending);
        }
        assert_eq!(FULL_READY_ROWS_VISITED.with(|visited| visited.get()), 0);
        Ok(())
    }

    #[test]
    fn fresh_object_write_skips_confirmed_pack_catalogue() -> Result<()> {
        use crate::core::performance::metadata_scans::thread_rows;

        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Full)?;
        vault.lock_inner()?.publisher_signal.stop();
        let mut scans = Vec::new();
        for count in [1, 17] {
            for index in 0..count {
                let key = format!("batch-{count}/object-{index}");
                vault.put_object(key.as_bytes(), key.as_bytes())?;
                let pack = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
                let inner = vault.lock_inner()?;
                let tx = inner.db.read()?;
                assert!(super::super::full_storage::confirmed(
                    &tx,
                    pack.prepared.pack_id,
                )?);
                // No configured store is owed the pack once full storage holds it.
                let key = ready_key(pack.prepared.pack_id.slot());
                assert!(tx.get_raw(Table::Settings, &key)?.is_none());
            }
            let before = thread_rows(Table::Settings);
            let key = format!("probe-{count}");
            vault.put_object(key.as_bytes(), b"one new object")?;
            scans.push(thread_rows(Table::Settings) - before);
            assert_eq!(vault.get_object(key.as_bytes())?, b"one new object");
            assert!(vault.flush_remote_pack(true)?.is_some());
        }
        assert_eq!(scans[0], scans[1]);
        Ok(())
    }

    #[test]
    fn read_cost_does_not_grow_with_kept_preparations() -> Result<()> {
        use crate::core::performance::metadata_scans::thread_rows;

        // A Full without a store keeps every preparation for a later store.
        // Reading a moved pack must not visit them.
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Full)?;
        vault.lock_inner()?.publisher_signal.stop();
        vault.put_object(b"probe", b"the object read after every batch")?;
        vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        let mut scans = Vec::new();
        for count in [1, 17] {
            for index in 0..count {
                let key = format!("batch-{count}/object-{index}");
                vault.put_object(key.as_bytes(), key.as_bytes())?;
                vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
            }
            let before = thread_rows(Table::Settings);
            assert_eq!(
                vault.get_object(b"probe")?,
                b"the object read after every batch"
            );
            scans.push(thread_rows(Table::Settings) - before);
        }
        assert_eq!(scans[0], scans[1]);
        Ok(())
    }

    #[test]
    fn eviction_round_cost_does_not_grow_with_kept_preparations_without_a_peer() -> Result<()> {
        use crate::core::performance::metadata_scans::thread_rows;

        // A lone Partial keeps preparations until its store confirms them. No
        // peer can confirm them, so each eviction round must not visit them.
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Partial)?;
        vault.lock_inner()?.publisher_signal.stop();
        let mut scans = Vec::new();
        for count in [1, 17] {
            for index in 0..count {
                let key = format!("batch-{count}/file-{index}");
                vault.write_file(&key, key.as_bytes())?;
                vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
            }
            let inner = vault.lock_inner()?;
            let before = thread_rows(Table::Settings);
            inner.release_peer_confirmed_staging()?;
            scans.push(thread_rows(Table::Settings) - before);
        }
        assert_eq!(scans, [0, 0]);
        Ok(())
    }

    #[test]
    fn a_cached_unit_is_read_without_opening_kept_staged_catalogues() -> Result<()> {
        // Finding a unit among staged preparations decrypts every staged
        // catalogue. A unit the cache holds must be served before that scan:
        // an unreadable kept catalogue proves the scan never ran.
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Partial)?;
        vault.lock_inner()?.publisher_signal.stop();
        vault.write_file("cached", b"content that only the cache holds")?;
        let cached = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        let bytes = vault.prepared_remote_pack_bytes(&cached)?;
        vault
            .lock_inner()?
            .cas
            .cache_confirmed_pack(&cached.locator, &bytes)?;
        std::fs::remove_file(
            root.path()
                .join("staging")
                .join(spool_name(cached.prepared.pack_id.slot())),
        )?;
        vault.write_file("kept", b"content still waiting in staging")?;
        let kept = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.put_raw(
                Table::Settings,
                &ready_key(kept.prepared.pack_id.slot()),
                b"not a sealed catalogue",
            )?;
            tx.commit()?;
        }
        let cas = Arc::clone(&vault.lock_inner()?.cas);
        for (unit, _, _) in &cached.locator.units() {
            assert!(cas.has_cached_chunk(unit)?);
        }
        Ok(())
    }

    #[test]
    fn presence_checks_do_not_read_units_but_reads_still_verify_them() -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};

        // Eviction and content marks ask whether every covered unit is held;
        // reading and hashing each one made those rounds cost the whole cache.
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Partial)?;
        vault.lock_inner()?.publisher_signal.stop();
        vault.write_file("staged", b"content held only in a staged pack")?;
        let pack = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        let (unit, offset, _) = pack.locator.units()[0];
        let mut spool = std::fs::OpenOptions::new().write(true).open(
            root.path()
                .join("staging")
                .join(spool_name(pack.prepared.pack_id.slot())),
        )?;
        spool.seek(SeekFrom::Start(offset))?;
        spool.write_all(&[0xff; 8])?;
        drop(spool);
        let cas = Arc::clone(&vault.lock_inner()?.cas);
        assert!(cas.has_cached_chunk(&unit)?);
        // A unit is named by its plaintext: its bytes are checked when it is
        // opened, and the damaged range does not open.
        assert!(vault.read_file("staged").is_err());
        Ok(())
    }

    #[test]
    fn full_storage_ready_limit_and_legacy_index_rebuild() -> Result<()> {
        use crate::core::storage::checkpoint_fence;

        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Partial)?;
        let mut packs = Vec::new();
        for index in 0..3 {
            let key = format!("pending-{index}");
            vault.write_file(&key, key.as_bytes())?;
            packs.push(vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?);
        }
        vault.flush_pending_records()?;
        let fence = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.remove_raw(Table::Settings, FULL_PENDING_INITIALIZED)?;
            for pack in &packs {
                tx.remove_raw(
                    Table::Settings,
                    &full_pending_key(pack.prepared.pack_id.slot()),
                )?;
            }
            let fence = checkpoint_fence::acquire(&tx, [1; 32], 1)?;
            tx.commit()?;
            fence
        };
        vault.close()?;

        let vault = Vault::open(root.path(), "pw")?;
        {
            let inner = vault.lock_inner()?;
            assert!(
                inner
                    .db
                    .read()?
                    .get_raw(Table::Settings, FULL_PENDING_INITIALIZED)?
                    .is_none()
            );
            let tx = inner.db.write_for_checkpoint(&fence)?;
            checkpoint_fence::release(&tx, &fence)?;
            tx.commit()?;
            ensure_full_pending_index(&inner.db, inner.device_id)?;
        }
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        FULL_READY_ROWS_VISITED.with(|visited| visited.set(0));
        assert_eq!(full_storage_packs(&tx, inner.device_id, 1)?, packs[..1]);
        assert_eq!(FULL_READY_ROWS_VISITED.with(|visited| visited.get()), 1);
        assert_eq!(full_storage_packs(&tx, inner.device_id, 3)?, packs);
        Ok(())
    }

    #[test]
    fn force_seals_and_publishes_a_write_without_a_store() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.write_file("body", b"locally published pack")?;
        let hash = vault.content_units("body")?[0];
        assert!(vault.known_pack_locators()?.is_empty());
        let pack = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        assert_eq!(vault.known_pack_locators()?, vec![pack.locator.clone()]);
        assert!(
            vault
                .pack_slot_publication(pack.prepared.pack_id)?
                .is_some()
        );
        assert_eq!(pack.locator.units()[0].0, hash);
        // No store is owed the pack; full storage holds it and reads serve it.
        assert_eq!(vault.read_file("body")?, b"locally published pack");
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert!(
            tx.get_raw(Table::Settings, &ready_key(pack.prepared.pack_id.slot()))?
                .is_none()
        );
        assert_eq!(tx.row_count(Table::OpenStagingPacks)?, 0);
        assert_eq!(tx.row_count(Table::OpenStagingUnits)?, 0);
        Ok(())
    }

    #[test]
    fn locator_reads_use_sparse_cache_after_reopen() -> Result<()> {
        use crate::core::storage::CiphertextSource;

        struct OneRange([u8; 32], Vec<u8>);
        impl CiphertextSource for OneRange {
            fn fetch_ciphertext(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
                assert_eq!(hash, self.0);
                Ok(Some(self.1.clone()))
            }
        }

        let root = tempfile::tempdir()?;
        let body = b"read from a located range";
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Partial)?;
        vault.write_file("first", b"leave the first range absent")?;
        vault.write_file("body", body)?;
        let hash = vault.content_units("body")?[0];
        let pack = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        let (_, offset, _) = pack
            .locator
            .unit_ranges()
            .find(|(unit, _, _)| *unit == hash)
            .ok_or(Error::Aborted)?;
        assert!(offset > 0);
        let bytes = vault.get_cached_ciphertext(&hash)?.ok_or(Error::Aborted)?;
        std::fs::remove_file(
            root.path()
                .join("staging")
                .join(spool_name(pack.prepared.pack_id.slot())),
        )?;
        assert!(vault.get_cached_ciphertext(&hash)?.is_none());
        vault.set_content_source(Arc::new(OneRange(hash, bytes.clone())))?;
        assert_eq!(vault.read_file("body")?, body);
        vault.close()?;

        let name = crate::core::index::store_layout::StoreLayout::default()
            .path_of(&pack.locator.pack.to_string())
            .ok_or(Error::Aborted)?;
        let path = root.path().join("cache").join(name);
        let data = std::fs::read(&path)?;
        assert_eq!(data.len() as u64, pack.prepared.pack_id.length_bytes());
        assert!(data[..offset as usize].iter().all(|b| *b == 0));
        assert_eq!(&data[offset as usize..][..bytes.len()], bytes.as_slice());

        let vault = Vault::open(root.path(), "pw")?;
        assert_eq!(vault.read_file("body")?, body);
        let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&[bytes[0] ^ 1])?;
        drop(file);
        vault.close()?;
        let vault = Vault::open(root.path(), "pw")?;
        // The damaged range does not open as the unit.
        assert!(vault.read_file("body").is_err());
        Ok(())
    }

    #[test]
    fn target_size_and_idle_time_seal_without_store_rounds() -> Result<()> {
        for by_size in [false, true] {
            let root = tempfile::tempdir()?;
            let vault = Vault::create(root.path(), "pw")?;
            let mut options = vault.write_options()?;
            let bytes = if by_size {
                options.remote_packs.pack_target_bytes = 64 * 1024;
                options.remote_packs.pack_small_unit_max_bytes = 64 * 1024;
                // Incompressible, so the pack reaches the target.
                let mut body = vec![0; 64 * 1024];
                blake3::Hasher::new()
                    .update(b"target size")
                    .finalize_xof()
                    .fill(&mut body);
                body
            } else {
                options.remote_packs.pack_flush_max_age_ms = 20;
                b"an idle short pack".to_vec()
            };
            vault.set_write_options(options)?;
            vault.write_file("body", &bytes)?;
            let deadline = Instant::now() + std::time::Duration::from_secs(5);
            while vault.known_pack_locators()?.is_empty() {
                assert!(
                    Instant::now() < deadline,
                    "The staging publisher did not seal"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert_eq!(vault.read_file("body")?, bytes);
        }
        Ok(())
    }

    /// Genuine small units of this vault, one per plaintext.
    fn tiny_units(vault: &Vault, count: usize) -> Vec<([u8; 32], Vec<u8>)> {
        (0..count as u32)
            .map(|index| vault.seal_unit_for_test(&index.to_be_bytes()))
            .collect::<Result<_>>()
            .unwrap_or_default()
    }

    #[test]
    fn a_pack_seals_at_the_unit_limit_whatever_its_length() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.lock_inner()?.publisher_signal.stop();
        let units = tiny_units(&vault, MAX_PACK_UNITS + 1);
        let refs: Vec<_> = units
            .iter()
            .map(|(hash, bytes)| (*hash, bytes.as_slice()))
            .collect();
        assert!(vault.append_repair_units(&refs).is_err());
        let finished = vault.append_repair_units(&refs[..MAX_PACK_UNITS])?;
        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].locator.units().len(), MAX_PACK_UNITS);
        let length = finished[0]
            .locator
            .pack
            .pack_id()
            .ok_or(Error::Aborted)?
            .length_bytes();
        assert!(length < vault.write_options()?.remote_packs.pack_target_bytes);
        // A full pack's survivors fit one reclamation page, so it can be repacked.
        assert!(
            crate::core::index::finality::reclamation_pages::repacked_entry_fits(MAX_PACK_UNITS)
        );
        let (hash, bytes) = &units[MAX_PACK_UNITS];
        assert!(vault.append_remote_pack_unit(*hash, bytes)?.is_empty());
        let next = vault.flush_repair_pack()?.ok_or(Error::Aborted)?;
        assert_eq!(next.locator.units().len(), 1);
        Ok(())
    }

    #[test]
    fn a_sealed_pack_is_a_verified_position() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.lock_inner()?.publisher_signal.stop();
        for (hash, bytes) in tiny_units(&vault, 3) {
            assert!(vault.append_remote_pack_unit(hash, &bytes)?.is_empty());
        }
        let sealed = vault.flush_repair_pack()?.ok_or(Error::Aborted)?;
        let pack = sealed.locator.pack.pack_id().ok_or(Error::Aborted)?;
        let inner = vault.lock_inner()?;
        assert!(crate::core::storage::verified_positions::holds_pack(
            &inner.db.read()?,
            pack
        )?);
        Ok(())
    }

    #[test]
    fn a_streamed_write_starts_a_new_pack_at_the_unit_limit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let space = StagingSpace::new(root.path());
        let mut builder = WritePackBuilder::new(
            root.path().to_path_buf(),
            space,
            RemotePackOptions::default(),
            false,
        );
        for index in 0..=MAX_PACK_UNITS as u32 {
            let bytes = vec![0; PACKED_UNIT_OVERHEAD_BYTES as usize + 1];
            let mut hash = [0; 32];
            hash[..4].copy_from_slice(&index.to_be_bytes());
            builder.add(hash, crate::core::index::UnitEncryption::TEST, bytes)?;
        }
        let counts: Vec<_> = builder.packs.iter().map(|pack| pack.units.len()).collect();
        assert_eq!(counts, [MAX_PACK_UNITS, 1]);
        Ok(())
    }

    #[test]
    fn a_streamed_write_seals_before_its_locator_crosses_the_record_limit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let space = StagingSpace::new(root.path());
        let mut builder = WritePackBuilder::new(
            root.path().to_path_buf(),
            space,
            RemotePackOptions::default(),
            false,
        );
        // Every unit in its own subtree and epoch: the costliest groups.
        for index in 0..MAX_PACK_UNITS as u64 {
            let bytes = vec![0; PACKED_UNIT_OVERHEAD_BYTES as usize + 1];
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&index.to_be_bytes());
            let mut epoch = [0x3c; 32];
            epoch[..8].copy_from_slice(&index.to_be_bytes());
            let mut subtree = [0x5a; 16];
            subtree[..8].copy_from_slice(&index.to_be_bytes());
            let encryption = UnitEncryption {
                scheme: crate::core::index::ContentScheme::V1,
                epoch: crate::core::index::KeyEpoch(epoch),
                subtree: crate::core::index::SubtreeId(subtree),
            };
            builder.add(hash, encryption, bytes)?;
        }
        let counts: Vec<_> = builder.packs.iter().map(|pack| pack.units.len()).collect();
        assert_eq!(counts.len(), 2);
        assert!(counts[0] < MAX_PACK_UNITS);
        assert_eq!(counts.iter().sum::<usize>(), MAX_PACK_UNITS);
        for pack in &builder.packs {
            // The longest name a sealed pack could get.
            let name = ObjectName::Pack {
                owner: crate::core::index::DeviceId([0xff; 32]),
                slot: u64::MAX,
                hash: [0xff; 32],
                len: pack.length_bytes,
            };
            let locator = PackLocator::from_units(name, pack.units.clone());
            assert!(locator.is_well_formed());
            assert!(locator.record_bytes()? <= crate::core::index::MAX_PACK_LOCATOR_RECORD_BYTES);
        }
        assert!(
            builder.packs[0]
                .locator
                .is_full(builder.packs[0].length_bytes)
        );
        Ok(())
    }

    #[test]
    fn reopened_vault_publishes_an_interrupted_seal() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.write_file("body", b"seal finished before publication")?;
        let prepared = {
            let mut inner = vault.lock_inner()?;
            let key = inner.expired_remote_pack_key(true).ok_or(Error::Aborted)?;
            let pack = inner.remote_packs.remove(&key).ok_or(Error::Aborted)?;
            persist_remote_pack_direct(&inner.db, inner.device_id, &pack)?
        };
        assert!(
            vault
                .pack_slot_publication(prepared.prepared.pack_id)?
                .is_none()
        );
        vault.close()?;
        let vault = Vault::open(root.path(), "pw")?;
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while vault
            .pack_slot_publication(prepared.prepared.pack_id)?
            .is_none()
        {
            assert!(
                Instant::now() < deadline,
                "The staging publisher did not resume"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(vault.known_pack_locators()?, vec![prepared.locator]);
        Ok(())
    }

    #[test]
    fn reads_a_sealed_staging_range_and_checks_its_hash() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Partial)?;
        let plaintext = b"sealed staging ciphertext survives without the old local copy";
        vault.write_file("staged", plaintext)?;
        let pack = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        let hash = vault.content_units("staged")?[0];
        assert!(!root.path().join("storage/units").exists());
        assert_eq!(vault.read_file("staged")?, plaintext);
        vault.publish_pack_slot(pack.prepared, vec![pack.locator.clone()])?;
        assert!(vault.get_cached_ciphertext(&hash)?.is_some());
        let directory = spool(root.path(), false)?;
        let mut file = directory.open_file(&spool_name(pack.prepared.pack_id.slot()), false)?;
        let mut first = [0];
        file.read_exact(&mut first)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&[first[0] ^ 1])?;
        file.sync_all()?;
        drop(file);
        // A unit is named by its plaintext: the damaged range is refused when
        // it is opened, not when it is read.
        assert!(vault.get_cached_ciphertext(&hash)?.is_some());
        vault.close()?;
        let vault = Vault::open(root.path(), "pw")?;
        assert!(vault.read_file("staged").is_err());
        Ok(())
    }

    #[test]
    fn open_pack_survives_reopen_and_can_be_appended() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (first_hash, first, second_hash, second) = {
            let vault = Vault::create(root.path(), "pw")?;
            // Incompressible bodies keep their stored length of 40 + 40.
            let mut body = [0; 80];
            blake3::Hasher::new()
                .update(b"reopened open pack")
                .finalize_xof()
                .fill(&mut body);
            let (first_hash, first) = vault.seal_unit_for_test(&body[..40])?;
            let (second_hash, second) = vault.seal_unit_for_test(&body[40..])?;
            vault.close()?;
            (first_hash, first, second_hash, second)
        };
        let name = {
            let vault = Vault::open(root.path(), "pw")?;
            vault.append_remote_pack_unit(first_hash, &first)?;
            let name = {
                let inner = vault.lock_inner()?;
                inner
                    .remote_packs
                    .values()
                    .next()
                    .ok_or(Error::Aborted)?
                    .name
                    .clone()
            };
            vault.close()?;
            name
        };
        let vault = Vault::open(root.path(), "pw")?;
        vault.append_remote_pack_unit(second_hash, &second)?;
        {
            let inner = vault.lock_inner()?;
            let open = inner.remote_packs.get(&name).ok_or(Error::Aborted)?;
            assert_eq!(open.name, name);
            assert_eq!(
                open.units
                    .iter()
                    .map(|(unit, offset, length, _)| (*unit, *offset, *length))
                    .collect::<Vec<_>>(),
                vec![(first_hash, 0, 80), (second_hash, 80, 80)]
            );
        }
        let prepared = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        assert_eq!(
            std::fs::read(
                root.path()
                    .join("staging")
                    .join(spool_name(prepared.prepared.pack_id.slot()),)
            )?,
            [first, second].concat()
        );
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert_eq!(tx.row_count(Table::OpenStagingPacks)?, 0);
        assert_eq!(tx.row_count(Table::OpenStagingUnits)?, 0);
        Ok(())
    }

    #[test]
    fn reopen_truncates_uncommitted_open_pack_bytes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let (hash, ciphertext) = vault.seal_unit_for_test(&[3; 24])?;
        vault.append_remote_pack_unit(hash, &ciphertext)?;
        let (path, orphan) = {
            let inner = vault.lock_inner()?;
            let open = inner.remote_packs.values().next().ok_or(Error::Aborted)?;
            let mut file = open.directory.open_file(&open.name, false)?;
            file.seek(SeekFrom::End(0))?;
            file.write_all(b"uncommitted")?;
            file.sync_all()?;
            let orphan = "open-ffffffffffffffffffffffffffffffff.pack";
            open.directory.create_file(orphan)?;
            (
                open.directory.path().join(&open.name),
                open.directory.path().join(orphan),
            )
        };
        drop(vault);
        let vault = Vault::open(root.path(), "pw")?;
        assert_eq!(std::fs::read(path)?, ciphertext);
        assert!(!orphan.exists());
        assert!(vault.lock_inner()?.open_remote_pack_contains(&hash));
        Ok(())
    }

    #[test]
    fn failed_pack_batch_rolls_back_publications_confirmations_and_completions() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.set_role(crate::core::Role::Partial)?;
        let packs = prepare_batch(&vault)?;
        let before = vault.local_frontier()?;
        let pending = vault.pending_record_count()?;
        let store = StoreId([7; 16]);
        let mut invalid = packs.clone();
        invalid[2].prepared.units_root[0] ^= 1;
        assert!(vault.publish_remote_pack_uploads(&store, &invalid).is_err());
        assert_eq!(vault.local_frontier()?, before);
        assert_eq!(vault.pending_record_count()?, pending);
        assert_eq!(vault.pending_remote_packs(8)?, packs);
        for pack in &packs {
            assert!(
                vault
                    .pack_slot_publication(pack.prepared.pack_id)?
                    .is_none()
            );
            assert!(!vault.store_has_pack(&store, &pack.locator.pack)?);
            assert!(!vault.prepared_remote_pack_bytes(pack)?.is_empty());
        }
        vault.publish_remote_pack_uploads(&store, &packs)?;
        assert!(vault.pending_remote_packs(8)?.is_empty());
        vault.fsck(true)?;
        Ok(())
    }

    #[test]
    fn pack_publication_crash_child() -> Result<()> {
        let Some(path) = std::env::var_os("CIPHERFS_PACK_BATCH_CRASH_PATH") else {
            return Ok(());
        };
        let vault = Vault::open(path, "pw")?;
        let packs = vault.pending_remote_packs(8)?;
        assert_eq!(packs.len(), 3);
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        vault.publish_remote_pack_uploads(&StoreId([7; 16]), &packs)?;
        panic!("Pack batch crash boundary was not reached");
    }

    #[test]
    fn pack_batch_crashes_keep_atomic_metadata_and_delete_spools_after_commit() -> Result<()> {
        for point in [
            "before_remote_pack_commit",
            "after_remote_pack_commit",
            "after_remote_spool_remove",
        ] {
            let root = tempfile::tempdir()?;
            let vault = Vault::create(root.path(), "pw")?;
            vault.set_role(crate::core::Role::Partial)?;
            let packs = prepare_batch(&vault)?;
            vault.flush_pending_records()?;
            vault.close()?;
            let output = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "core::vault::remote_packs::placement_tests::pack_publication_crash_child",
                    "--test-threads=1",
                ])
                .env("CIPHERFS_PACK_BATCH_CRASH_PATH", root.path())
                .env("CIPHERFS_PENDING_CRASH_POINT", point)
                .output()?;
            assert_eq!(
                output.status.code(),
                Some(86),
                "{point}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            for pack in &packs {
                assert_eq!(
                    spool(root.path(), false)?
                        .open_file(&spool_name(pack.prepared.pack_id.slot()), false)
                        .is_ok(),
                    point != "after_remote_spool_remove"
                );
            }
            let vault = Vault::open(root.path(), "pw")?;
            let committed = point != "before_remote_pack_commit";
            assert_eq!(
                vault.pending_remote_packs(8)?.len(),
                if committed { 0 } else { 3 }
            );
            for pack in &packs {
                assert_eq!(
                    vault
                        .pack_slot_publication(pack.prepared.pack_id)?
                        .is_some(),
                    committed
                );
                assert_eq!(
                    vault.store_has_pack(&StoreId([7; 16]), &pack.locator.pack)?,
                    committed
                );
            }
            vault.publish_remote_pack_uploads(&StoreId([7; 16]), &packs)?;
            assert!(vault.pending_remote_packs(8)?.is_empty());
            vault.fsck(true)?;
            vault.close()?;
        }
        Ok(())
    }

    #[test]
    fn repair_replacements_omit_only_effectively_retired_units() -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        struct TestClock(AtomicU64);
        impl Clock for TestClock {
            fn now_ms(&self) -> u64 {
                self.0.load(Ordering::SeqCst)
            }
        }
        let acknowledge = |vault: &Vault| -> Result<()> {
            vault.flush_pending_records()?;
            let device = vault.device_id()?;
            let seq = vault
                .local_frontier()?
                .into_iter()
                .filter(|position| position.device == device)
                .map(|position| position.seq)
                .max()
                .expect("acknowledge: local_frontier seq missing");
            vault.mark_published(seq)
        };
        for has_live_unit in [false, true] {
            let root = tempfile::tempdir()?;
            let day = crate::core::index::retirement::DAY_MS;
            let clock = Arc::new(TestClock(AtomicU64::new(day)));
            let vault = Vault::create_with_clock(root.path(), "pw", clock.clone())?;
            // Keep staged remote preparations pending rather than letting a
            // storeless full-role device transfer and drop them in the background.
            vault.set_role(crate::core::Role::Partial)?;
            vault.write_file("history", b"old body that will be retired")?;
            let old = vault.head("history")?.version;
            let old_hash = vault.content_units("history")?[0];
            let old_bytes = vault
                .get_cached_ciphertext(&old_hash)?
                .expect("old_hash cached ciphertext missing");
            let live = if has_live_unit {
                vault.write_file("live", b"still retained body in the same prepared pack")?;
                let hash = vault.content_units("live")?[0];
                let bytes = vault
                    .get_cached_ciphertext(&hash)?
                    .expect("live hash cached ciphertext missing");
                Some((hash, bytes))
            } else {
                None
            };
            vault.append_remote_pack_unit(old_hash, &old_bytes)?;
            if let Some((hash, ref bytes)) = live {
                vault.append_remote_pack_unit(hash, bytes)?;
            }
            let original = vault
                .flush_repair_pack()?
                .expect("flush_repair_pack(original) returned None");
            vault.publish_pack_slot(original.prepared, vec![original.locator.clone()])?;
            acknowledge(&vault)?;
            clock.0.store(2 * day, Ordering::SeqCst);
            vault.write_file("history", b"new protected current body")?;
            acknowledge(&vault)?;
            assert!(vault.purge_version(&old)?.is_some());
            clock.0.store(33 * day, Ordering::SeqCst);
            assert!(vault.unretired_units(&[old_hash])?.is_empty());
            let mut replacements = Vec::new();
            if let Some((hash, bytes)) = live {
                vault.append_remote_pack_unit(hash, &bytes)?;
                replacements.push(
                    vault
                        .flush_repair_pack()?
                        .expect("flush_repair_pack(replacement) returned None"),
                );
            }
            vault
                .replace_damaged_staged_pack(&original, &replacements)
                .unwrap_or_else(|e| {
                    panic!(
                        "replace_damaged_staged_pack failed (has_live_unit={has_live_unit}): {e:?}"
                    )
                });
            assert!(
                vault
                    .pack_slot_publication(original.prepared.pack_id)?
                    .is_some()
            );
            let pending = vault.pending_remote_packs(8)?;
            assert!(!pending.contains(&original));
            assert!(
                replacements
                    .iter()
                    .all(|replacement| pending.contains(replacement))
            );
        }
        Ok(())
    }

    #[test]
    fn damaged_spool_is_released_only_after_durable_complete_replacements() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "pw")?;
        let (hash, bytes) =
            vault.seal_unit_for_test(b"immutable packed unit used to exercise retry behavior")?;
        let bytes = bytes.as_slice();
        vault.append_remote_pack_unit(hash, bytes)?;
        let original = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        vault.append_remote_pack_unit(hash, bytes)?;
        let replacement = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
        assert!(vault.replace_damaged_staged_pack(&original, &[]).is_err());
        assert_eq!(vault.prepared_remote_pack_bytes(&original)?, bytes);
        vault.close()?;
        let vault = Vault::open(&path, "pw")?;
        assert_eq!(vault.prepared_remote_pack_bytes(&replacement)?, bytes);
        vault.replace_damaged_staged_pack(&original, std::slice::from_ref(&replacement))?;
        assert_eq!(vault.pending_remote_packs(8)?, vec![replacement]);
        assert!(vault.prepared_remote_pack_bytes(&original).is_err());
        Ok(())
    }

    #[test]
    fn staging_is_retained_until_every_configured_store_confirms() -> Result<()> {
        use crate::core::storage::{StoreConfig, StoreLocation};
        let root = tempfile::tempdir()?;
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "pw")?;
        vault.set_role(crate::core::Role::Partial)?;
        let first = StoreId([1; 16]);
        let second = StoreId([2; 16]);
        vault.lock_inner()?.db.set_local_stores(&[
            StoreConfig::new(
                first,
                StoreLocation::Directory {
                    path: root.path().join("first"),
                    cloud_folder: false,
                },
            ),
            StoreConfig::new(
                second,
                StoreLocation::Directory {
                    path: root.path().join("second"),
                    cloud_folder: false,
                },
            ),
        ])?;
        let (hash, bytes) =
            vault.seal_unit_for_test(b"immutable packed unit used to exercise retry behavior")?;
        vault.append_remote_pack_unit(hash, &bytes)?;
        let pack = vault.flush_repair_pack()?.ok_or(Error::Aborted)?;
        assert_eq!(
            vault.pending_remote_packs_for_store(first, 8)?,
            vec![pack.clone()]
        );
        assert_eq!(
            vault.pending_remote_packs_for_store(second, 8)?,
            vec![pack.clone()]
        );
        vault.publish_remote_pack_uploads(&first, std::slice::from_ref(&pack))?;
        vault.close()?;
        let vault = Vault::open(&path, "pw")?;
        assert!(vault.pending_remote_packs_for_store(first, 8)?.is_empty());
        assert_eq!(
            vault.pending_remote_packs_for_store(second, 8)?,
            vec![pack.clone()]
        );
        assert_eq!(vault.prepared_remote_pack_bytes(&pack)?, bytes);
        vault.publish_remote_pack_uploads(&second, std::slice::from_ref(&pack))?;
        assert!(vault.pending_remote_packs(8)?.is_empty());
        assert!(vault.prepared_remote_pack_bytes(&pack).is_err());
        Ok(())
    }
}

#[cfg(test)]
mod compression_tests {
    use super::*;
    use crate::core::index::{ContentScheme, SubtreeId};
    use crate::core::storage::metadata_store::{LocationRule, unit_locations_in};

    const MIB: usize = 1024 * 1024;

    /// Text that compresses far below nine tenths, different for each seed.
    fn text(seed: u8, length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| (index % 251) as u8 ^ seed)
            .collect()
    }

    /// Incompressible bytes, different for each seed.
    fn noise(seed: u8, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        blake3::Hasher::new()
            .update(&[seed])
            .finalize_xof()
            .fill(&mut bytes);
        bytes
    }

    /// The open pack holding the first unit of `path`: its tail and name.
    fn open_pack_of(vault: &Vault, path: &str) -> Result<(PackTail, OpenPackKey)> {
        let unit = vault.content_units(path)?[0];
        let inner = vault.lock_inner()?;
        let pack = inner
            .remote_packs
            .values()
            .find(|pack| pack.hashes.contains(&unit))
            .ok_or(Error::Aborted)?;
        Ok((pack.tail, pack.name.clone()))
    }

    fn schemes_of(vault: &Vault, unit: &[u8; 32]) -> Result<Vec<(ContentScheme, u64)>> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        Ok(unit_locations_in(&tx, unit, LocationRule::All)?
            .into_iter()
            .map(|location| (location.encryption.scheme, location.length_bytes))
            .collect())
    }

    #[test]
    fn a_unit_is_stored_compressed_only_when_its_frame_fits_nine_tenths() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("v"), "pw")?;
        let inner = vault.lock_inner()?;
        let keys = inner.subtree_unit_keys(SubtreeId::ROOT)?;
        let epoch = inner.current_epoch;
        let mut mixed = noise(1, 50_000);
        mixed.extend(text(1, 50_000));
        let overhead = PACKED_UNIT_OVERHEAD_BYTES as usize;
        for (plaintext, scheme) in [
            (text(0, 100_000), ContentScheme::V2),
            (noise(0, 100_000), ContentScheme::V1),
            (mixed, ContentScheme::V2),
            (b"a".to_vec(), ContentScheme::V1),
        ] {
            let (unit, encryption, ciphertext) = keys.seal(epoch, plaintext.clone())?;
            assert_eq!(
                encryption,
                UnitEncryption {
                    scheme,
                    ..keys.encryption(epoch)
                }
            );
            if scheme == ContentScheme::V1 {
                assert_eq!(ciphertext.len(), plaintext.len() + overhead);
            } else {
                assert!(ciphertext.len() - overhead <= plaintext.len() * 9 / 10);
            }
            assert_eq!(keys.encryption_of(&unit.id, &ciphertext)?, encryption);
            assert_eq!(
                keys.open(&unit, ciphertext, None)?.as_slice(),
                plaintext.as_slice()
            );
        }
        Ok(())
    }

    #[test]
    fn small_compressed_writes_start_a_shared_tail_and_later_ones_join_it() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("v"), "pw")?;
        vault.lock_inner()?.publisher_signal.stop();
        // 6 MiB of text compresses far below 4 MiB: with no tail open, the
        // first such file starts a shared one.
        let first = text(1, 6 * MIB);
        vault.write_file("first", &first)?;
        vault.flush_pending_records()?;
        let (tail, shared) = open_pack_of(&vault, "first")?;
        assert!(matches!(tail, PackTail::Shared));
        // A body of unknown length is staged, read back once and joins it.
        let second = text(2, 6 * MIB);
        let staged = vault
            .prepare_write("second")?
            .read_from_reader(std::io::Cursor::new(second.clone()))?;
        vault.commit_write(staged)?;
        vault.flush_pending_records()?;
        let (tail, name) = open_pack_of(&vault, "second")?;
        assert!(matches!(tail, PackTail::Shared));
        assert_eq!(name, shared);
        // A body that does not compress keeps its own packs.
        vault.write_file("third", &noise(3, 5 * MIB))?;
        vault.flush_pending_records()?;
        assert!(matches!(
            open_pack_of(&vault, "third")?.0,
            PackTail::File(_)
        ));
        let open = vault
            .lock_inner()?
            .remote_packs
            .values()
            .map(|pack| pack.length_bytes)
            .sum::<u64>();
        assert_eq!(vault.staged_bytes()?, open);
        assert_eq!(vault.read_file("first")?, first);
        assert_eq!(vault.read_file("second")?, second);
        assert_eq!(vault.read_file("third")?, noise(3, 5 * MIB));
        Ok(())
    }

    /// Incompressible units sealed now whose ciphertext adds up to `total`.
    fn units_totalling(
        vault: &Vault,
        seed: u8,
        total: usize,
    ) -> Result<Vec<([u8; 32], UnitEncryption, Vec<u8>)>> {
        let inner = vault.lock_inner()?;
        let keys = inner.subtree_unit_keys(SubtreeId::ROOT)?;
        let overhead = PACKED_UNIT_OVERHEAD_BYTES as usize;
        [total / 2 - overhead, total - total / 2 - overhead]
            .into_iter()
            .enumerate()
            .map(|(index, length)| {
                let plaintext = noise(seed.wrapping_add(index as u8), length);
                let (unit, encryption, bytes) = keys.seal(inner.current_epoch, plaintext)?;
                assert_eq!(encryption.scheme, ContentScheme::V1);
                Ok((unit.id, encryption, bytes))
            })
            .collect()
    }

    #[test]
    fn the_shared_tail_line_is_judged_on_actual_ciphertext() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("v");
        let vault = Vault::create(&path, "pw")?;
        vault.lock_inner()?.publisher_signal.stop();
        let line = MIN_PACK_BYTES as usize;
        // (actual new ciphertext, buffered, every needed unit packed, shared)
        let cases = [
            (line - 1, true, true, true),
            (line - 1, false, true, true),
            (line, true, true, false),
            (line, false, true, false),
            (line + 1, true, true, false),
            (line + 1, false, true, false),
            (line - 1, true, false, false),
            (line - 1, false, false, false),
        ];
        for (case, (total, buffered, complete, shared)) in cases.into_iter().enumerate() {
            let units = units_totalling(&vault, case as u8 * 2, total)?;
            let mut inner = vault.lock_inner()?;
            let before = inner.staging_space.bytes()?;
            let mut builder = WritePackBuilder::new(
                path.clone(),
                inner.staging_space.clone(),
                inner.write_options.remote_packs,
                false,
            );
            if buffered {
                builder.buffer_small_body();
            }
            let mut needed: HashSet<[u8; 32]> = units.iter().map(|(id, _, _)| *id).collect();
            if !complete {
                needed.insert([0xee; 32]);
            }
            for (id, encryption, bytes) in &units {
                builder.add(*id, *encryption, bytes.clone())?;
            }
            let batch = builder.prepare(&inner, FileId([case as u8 + 1; 16]), &needed, false)?;
            let label = format!("case {case}: {total} B, buffered {buffered}");
            assert_eq!(batch.packs.len(), 1, "{label}");
            let pack = &batch.packs[0];
            assert_eq!(matches!(pack.tail, PackTail::Shared), shared, "{label}");
            assert_eq!(matches!(pack.tail, PackTail::File(_)), !shared, "{label}");
            assert_eq!(pack.length_bytes, total as u64, "{label}");
            let payload = pack.payload()?;
            for (id, _, bytes) in &units {
                let (_, offset, length, _) = pack
                    .units
                    .iter()
                    .find(|(unit, _, _, _)| unit == id)
                    .ok_or(Error::Aborted)?;
                assert_eq!(
                    &payload[*offset as usize..(*offset + *length) as usize],
                    bytes.as_slice(),
                    "{label}"
                );
            }
            // One pack's worth is held, never the body twice.
            assert!(
                inner.staging_space.bytes()? <= before + total as u64,
                "{label}"
            );
            batch.finish(&mut inner, false)?;
        }
        Ok(())
    }

    #[test]
    fn earlier_copies_keep_their_bytes_and_a_repack_keeps_each_scheme() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("v"), "pw")?;
        // A copy under scheme 1, sealed before any compressed write.
        let old = noise(9, 200_000);
        let receipt = vault.commit_write_receipt(
            vault
                .prepare_write("old")?
                .read_from_reader(std::io::Cursor::new(old.clone()))?,
        )?;
        vault.flush_pending_records()?;
        vault.flush_remote_pack(true)?;
        let plain = vault.content_units("old")?[0];
        let plain_bytes = vault.get_cached_ciphertext(&plain)?.ok_or(Error::Aborted)?;
        let plain_copies = schemes_of(&vault, &plain)?;
        assert!(
            plain_copies
                .iter()
                .all(|(scheme, _)| *scheme == ContentScheme::V1)
        );
        vault.write_file("new", &text(9, 200_000))?;
        vault.write_file("old-again", &old)?;
        vault.flush_pending_records()?;
        vault.flush_remote_pack(true)?;
        let packed = vault.content_units("new")?[0];
        let packed_bytes = vault
            .get_cached_ciphertext(&packed)?
            .ok_or(Error::Aborted)?;
        let packed_copies = schemes_of(&vault, &packed)?;
        assert!(
            packed_copies
                .iter()
                .all(|(scheme, _)| *scheme == ContentScheme::V2)
        );
        // The old copy is neither rewritten nor joined by a compressed one.
        assert_eq!(
            vault.get_cached_ciphertext(&plain)?,
            Some(plain_bytes.clone())
        );
        assert_eq!(schemes_of(&vault, &plain)?, plain_copies);
        // A repack moves each copy as it is, under its own scheme.
        vault.prepare_reclamation_file_units(
            receipt.file,
            vec![(plain, plain_bytes.clone()), (packed, packed_bytes.clone())],
        )?;
        for (unit, scheme, bytes) in [
            (plain, ContentScheme::V1, &plain_bytes),
            (packed, ContentScheme::V2, &packed_bytes),
        ] {
            let copies = schemes_of(&vault, &unit)?;
            assert!(copies.len() >= 2);
            assert!(
                copies
                    .iter()
                    .all(|copy| *copy == (scheme, bytes.len() as u64))
            );
        }
        assert_eq!(vault.read_file("old")?, old);
        assert_eq!(vault.read_file("new")?, text(9, 200_000));
        Ok(())
    }
}
