//! Reading unit ciphertext out of remote packs in a store.
//!
//! A unit's `PackLocator` names a pack and a byte range. Stores with range
//! support serve just that range; others serve the whole pack once, which is
//! kept briefly on disk so its other units are read without another download.
//! A missing, short or mismatched object is "not arrived" (`Ok(None)`); only
//! bytes that match the pack's name but not the unit's hash are corruption.

use crate::sync::object_store::{Fetch, ObjectName, ObjectStore, ObjectStoreError};
use cipherfs::core::Vault;
use cipherfs::core::index::UnitEncryption;
use cipherfs::core::storage::{CiphertextSource, StatedEncryption, UnitLocation};
use cipherfs::core::vault::PackLocatorIndex;
use std::collections::{BTreeMap, VecDeque, btree_map::Entry};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Where units live; implemented by the vault's locator index.
pub trait UnitLocator: Send + Sync {
    /// Every known location of `unit`.
    fn locate(&self, unit: &[u8; 32]) -> cipherfs::core::Result<Vec<UnitLocation>>;
    /// Whether the bytes read at a location are a ciphertext of `unit`
    /// under the location's encryption.
    fn verify(&self, unit: &[u8; 32], encryption: UnitEncryption, ciphertext: &[u8]) -> bool;
}

impl UnitLocator for PackLocatorIndex {
    fn locate(&self, unit: &[u8; 32]) -> cipherfs::core::Result<Vec<UnitLocation>> {
        PackLocatorIndex::locate(self, unit)
    }
    fn verify(&self, unit: &[u8; 32], encryption: UnitEncryption, ciphertext: &[u8]) -> bool {
        PackLocatorIndex::verify(self, unit, encryption, ciphertext).is_ok()
    }
}

/// Whole packs kept for stores without range reads.
const PACK_CACHE_ENTRIES: usize = 2;
const PACK_CACHE_TTL: Duration = Duration::from_secs(30);

struct CachedPack {
    name: ObjectName,
    file: Arc<Mutex<File>>,
    loaded: Instant,
}

enum UnitRead {
    Found(Vec<u8>),
    NotArrived,
    Corrupted,
}

/// A store as a content source for the vault's reads.
pub struct StoreContentSource {
    store: Arc<dyn ObjectStore>,
    locator: Arc<dyn UnitLocator>,
    source_id: String,
    cache: Mutex<VecDeque<CachedPack>>,
}

/// Register `store` as a content source of `vault`, next to its peers.
pub fn register_store_content_source(
    vault: &Vault,
    store: Arc<dyn ObjectStore>,
) -> cipherfs::core::Result<()> {
    vault.add_content_source(store_content_source(vault, store)?)
}

pub(super) fn store_content_source(
    vault: &Vault,
    store: Arc<dyn ObjectStore>,
) -> cipherfs::core::Result<Arc<dyn CiphertextSource>> {
    let source_id = format!("store:{:p}", Arc::as_ptr(&store).cast::<()>());
    let locator = Arc::new(vault.pack_locator_index()?);
    Ok(Arc::new(StoreContentSource::new(store, locator, source_id)))
}

fn store_error(error: ObjectStoreError) -> cipherfs::core::Error {
    let (store_error_kind, io_error_kind, raw_os_error, http_status_code) = match &error {
        ObjectStoreError::Io(error) => ("io", Some(error.kind()), error.raw_os_error(), None),
        ObjectStoreError::ContentUnavailable => ("unavailable", None, None, None),
        ObjectStoreError::AuthorizationRequired { .. } => ("authorization", None, None, None),
        ObjectStoreError::Integrity => ("integrity", None, None, None),
        ObjectStoreError::HttpStatus { status_code } => ("http", None, None, Some(*status_code)),
        ObjectStoreError::Transport(_) => ("transport", None, None, None),
        ObjectStoreError::Credential(_) => ("credential", None, None, None),
        _ => ("configuration", None, None, None),
    };
    tracing::warn!(
        error_code = "store_content_read_failed",
        store_error_kind,
        io_error_kind = ?io_error_kind,
        os_errno = raw_os_error,
        http_status_code,
        "Store content read failed"
    );
    match error {
        error @ ObjectStoreError::AuthorizationRequired { .. } => {
            cipherfs::core::Error::InvalidConfig(error.to_string())
        }
        ObjectStoreError::Transport(_) | ObjectStoreError::HttpStatus { .. } => {
            cipherfs::core::Error::ContentUnavailable
        }
        ObjectStoreError::Io(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::AddrNotAvailable
            ) =>
        {
            cipherfs::core::Error::ContentUnavailable
        }
        ObjectStoreError::Io(error) => cipherfs::core::Error::Io(error),
        ObjectStoreError::Integrity => {
            cipherfs::core::Error::Corrupted("Store content integrity failed".into())
        }
        _ => cipherfs::core::Error::ContentUnavailable,
    }
}

impl StoreContentSource {
    pub fn new(
        store: Arc<dyn ObjectStore>,
        locator: Arc<dyn UnitLocator>,
        source_id: String,
    ) -> Self {
        Self {
            store,
            locator,
            source_id,
            cache: Mutex::new(VecDeque::new()),
        }
    }

    fn cached(&self, name: &ObjectName) -> Option<Arc<Mutex<File>>> {
        let mut cache = self.cache.lock().ok()?;
        cache.retain(|pack| pack.loaded.elapsed() < PACK_CACHE_TTL);
        cache
            .iter()
            .find(|pack| pack.name == *name)
            .map(|pack| Arc::clone(&pack.file))
    }

    /// The whole pack, verified against its name; `None` when not arrived.
    fn whole_pack(&self, name: &ObjectName) -> Result<Option<Arc<Mutex<File>>>, ObjectStoreError> {
        if let Some(bytes) = self.cached(name) {
            return Ok(Some(bytes));
        }
        let mut file = tempfile::tempfile()?;
        if !self.store.get_to_writer(name, &mut file)? {
            return Ok(None);
        }
        let bytes = Arc::new(Mutex::new(file));
        if let Ok(mut cache) = self.cache.lock() {
            cache.push_front(CachedPack {
                name: *name,
                file: Arc::clone(&bytes),
                loaded: Instant::now(),
            });
            cache.truncate(PACK_CACHE_ENTRIES);
        }
        Ok(Some(bytes))
    }

    fn from_whole(
        &self,
        location: &UnitLocation,
        accepts: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<UnitRead, ObjectStoreError> {
        let Some(pack) = self.whole_pack(&location.pack)? else {
            return Ok(UnitRead::NotArrived);
        };
        let mut file = pack
            .lock()
            .map_err(|_| ObjectStoreError::Transport("pack cache lock poisoned"))?;
        let Some(end) = location.offset_bytes.checked_add(location.length_bytes) else {
            return Ok(UnitRead::Corrupted);
        };
        if end > file.metadata()?.len() {
            return Ok(UnitRead::Corrupted);
        }
        let len =
            usize::try_from(location.length_bytes).map_err(|_| ObjectStoreError::Integrity)?;
        let mut unit = vec![0; len];
        file.seek(SeekFrom::Start(location.offset_bytes))?;
        file.read_exact(&mut unit)?;
        Ok(if accepts(&unit) {
            UnitRead::Found(unit)
        } else {
            UnitRead::Corrupted
        })
    }

    /// The unit's bytes at one location, when `accepts` takes them.
    fn read_at(
        &self,
        location: &UnitLocation,
        accepts: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<UnitRead, ObjectStoreError> {
        if !self.store.supports_range() || self.cached(&location.pack).is_some() {
            return self.from_whole(location, accepts);
        }
        match self
            .store
            .get_range(&location.pack, location.offset_bytes, location.length_bytes)?
        {
            Fetch::NotArrived => Ok(UnitRead::NotArrived),
            Fetch::Found(unit) if accepts(&unit) => Ok(UnitRead::Found(unit)),
            // A range cannot prove the object matches its name; check the
            // whole pack before calling it corrupt.
            Fetch::Found(_) => self.from_whole(location, accepts),
        }
    }

    /// Locations this build can open, packs already on disk first, and the
    /// scheme of a location passed over because this build does not open
    /// it. Such a location is never read: no request is made for it.
    fn locations(
        &self,
        hash: &[u8; 32],
    ) -> cipherfs::core::Result<(Vec<UnitLocation>, Option<u32>)> {
        let mut unsupported = None;
        let mut locations = self.locator.locate(hash)?;
        locations.retain(|location| {
            let opened = location.encryption.scheme.is_opened();
            if !opened {
                unsupported = Some(location.encryption.scheme.code());
            }
            opened
        });
        locations.sort_by_key(|location| self.cached(&location.pack).is_none());
        Ok((locations, unsupported))
    }

    /// Read adjacent units of one pack with as few range requests as possible.
    fn fetch_ranges(
        &self,
        pack: &ObjectName,
        mut units: Vec<([u8; 32], UnitLocation)>,
        accept: &mut dyn FnMut([u8; 32], UnitEncryption, &[u8]) -> cipherfs::core::Result<()>,
    ) -> cipherfs::core::Result<()> {
        units.sort_by_key(|(_, location)| location.offset_bytes);
        let mut runs: Vec<(u64, u64, Vec<([u8; 32], UnitLocation)>)> = Vec::new();
        for (hash, location) in units {
            match runs.last_mut() {
                Some((start, len, members)) if *start + *len == location.offset_bytes => {
                    *len += location.length_bytes;
                    members.push((hash, location));
                }
                _ => runs.push((
                    location.offset_bytes,
                    location.length_bytes,
                    vec![(hash, location)],
                )),
            }
        }
        for (start, len, members) in runs {
            let Fetch::Found(bytes) = self
                .store
                .get_range(pack, start, len)
                .map_err(store_error)?
            else {
                continue;
            };
            for (hash, location) in members {
                if let Some(unit) =
                    slice(&bytes, location.offset_bytes - start, location.length_bytes)
                    && self.locator.verify(&hash, location.encryption, unit)
                {
                    accept(hash, location.encryption, unit)?;
                }
            }
        }
        Ok(())
    }
}

fn slice(bytes: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    bytes.get(usize::try_from(offset).ok()?..usize::try_from(end).ok()?)
}

impl CiphertextSource for StoreContentSource {
    fn fetch_store_original(
        &self,
        store: cipherfs::core::StoreId,
        reference: cipherfs::core::index::SegmentRef,
    ) -> cipherfs::core::Result<Option<Vec<u8>>> {
        use cipherfs::core::index::container;
        match self
            .store
            .get(&ObjectName::Store(store))
            .map_err(store_error)?
        {
            Fetch::Found(bytes) if bytes.is_empty() => {}
            _ => return Ok(None),
        }
        let prefix = ObjectName::device_segment_prefix(&reference.device);
        let floor = reference
            .seq
            .saturating_sub(container::CONTAINER_MAX_SEGMENTS_COUNT as u64);
        let mut after = Some(ObjectName::segment_cursor_after(&reference.device, floor));
        loop {
            let page = self
                .store
                .list(&prefix, after.as_deref(), 128)
                .map_err(store_error)?;
            for entry in page.entries {
                let Some(name) = ObjectName::parse(&entry.name) else {
                    continue;
                };
                let eligible = match name {
                    ObjectName::Segment { seq, hash, .. } => {
                        seq == reference.seq && hash == reference.hash
                    }
                    ObjectName::SegmentContainer { first, last, .. } => {
                        first <= reference.seq && reference.seq <= last
                    }
                    _ => false,
                };
                if !eligible {
                    if matches!(name, ObjectName::Segment { seq, .. } if seq > reference.seq)
                        || matches!(name, ObjectName::SegmentContainer { first, .. } if first > reference.seq)
                    {
                        return Ok(None);
                    }
                    continue;
                }
                let Fetch::Found(bytes) = self.store.get(&name).map_err(store_error)? else {
                    continue;
                };
                if matches!(name, ObjectName::Segment { .. }) {
                    if name.matches_payload(&bytes) {
                        return Ok(Some(bytes));
                    }
                } else if let Some(original) =
                    container::archived_original(name, &bytes, reference)?
                {
                    return Ok(Some(original));
                }
            }
            after = page.next_after;
            if after.is_none() {
                return Ok(None);
            }
        }
    }

    /// The store's identity marker is read before and after the packs, so an
    /// unmounted or replaced store, which answers "missing" for every name,
    /// confirms nothing.
    fn confirms_absent(&self, store: cipherfs::core::StoreId, hash: &[u8; 32]) -> bool {
        let marked = || {
            matches!(self.store.get(&ObjectName::Store(store)),
                Ok(Fetch::Found(bytes)) if bytes.is_empty())
        };
        // A location in a scheme this build does not open is not tried.
        let Ok((locations, None)) = self.locations(hash) else {
            return false;
        };
        self.store.content_available()
            && !locations.is_empty()
            && marked()
            && locations
                .iter()
                .all(|location| matches!(self.store.confirms_absent(&location.pack), Ok(true)))
            && marked()
    }

    fn source_id(&self) -> Option<String> {
        Some(self.source_id.clone())
    }

    fn is_closed(&self) -> bool {
        self.store.is_closed()
    }

    fn fetch_ciphertext(&self, hash_bytes: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
        let hash: [u8; 32] = hash_bytes
            .try_into()
            .map_err(|_| cipherfs::core::Error::Corrupted("Invalid content hash length".into()))?;
        Ok(self.fetch_unit(&hash)?.map(|(_, unit)| unit))
    }

    /// A unit read from a pack is encrypted as that pack's locator says.
    fn fetch_unit(
        &self,
        hash: &[u8; 32],
    ) -> cipherfs::core::Result<Option<(StatedEncryption, Vec<u8>)>> {
        let locator = Arc::clone(&self.locator);
        self.fetch_unit_checked(hash, &mut |stated, unit| match stated {
            Some(encryption) if locator.verify(hash, encryption, unit) => Ok(stated),
            _ => Err(cipherfs::core::Error::Corrupted(
                "Store unit copy does not open".into(),
            )),
        })
    }

    /// Every location is a candidate: its bytes go to `check` under the
    /// location's encryption, and a refused copy moves on to the next one.
    fn fetch_unit_checked(
        &self,
        hash: &[u8; 32],
        check: &mut cipherfs::core::storage::UnitCheck<'_>,
    ) -> cipherfs::core::Result<Option<(StatedEncryption, Vec<u8>)>> {
        if !self.store.content_available() {
            return Err(cipherfs::core::Error::ContentUnavailable);
        }
        let mut corrupted = false;
        let mut failure = None;
        let (locations, unsupported) = self.locations(hash)?;
        for location in locations {
            let mut accepted = None;
            let read = self.read_at(&location, &mut |unit| match check(
                Some(location.encryption),
                unit,
            ) {
                Ok(encryption) => {
                    accepted = Some(encryption);
                    true
                }
                Err(_) => false,
            });
            match read {
                Ok(UnitRead::Found(unit)) => {
                    return Ok(Some((accepted.unwrap_or(Some(location.encryption)), unit)));
                }
                Ok(UnitRead::NotArrived) => {}
                Ok(UnitRead::Corrupted) => corrupted = true,
                Err(error) => failure = Some(error),
            }
        }
        // A copy only a newer build opens says more than a missing or
        // damaged one: the content is intact and an upgrade reads it.
        if let Some(scheme) = unsupported {
            return Err(cipherfs::core::Error::UnsupportedContentScheme(scheme));
        }
        if corrupted {
            return Err(cipherfs::core::Error::Corrupted(
                "A store pack does not hold the unit its locator names".into(),
            ));
        }
        match failure {
            Some(error) => Err(store_error(error)),
            None => Ok(None),
        }
    }

    fn hint_units(&self, hashes: &[[u8; 32]]) {
        if !self.store.content_available() || !self.store.supports_range() {
            return;
        }
        let mut packs: Vec<ObjectName> = Vec::new();
        for hash in hashes {
            let Ok((locations, _)) = self.locations(hash) else {
                continue;
            };
            if let Some(location) = locations.into_iter().next()
                && !packs.contains(&location.pack)
            {
                packs.push(location.pack);
            }
        }
        for pack in packs {
            if self.cached(&pack).is_none() {
                self.store.prefetch_content(&pack);
            }
        }
    }

    fn fetch_units(&self, hashes: &[[u8; 32]]) -> cipherfs::core::Result<Vec<([u8; 32], Vec<u8>)>> {
        let mut found = Vec::new();
        self.fetch_units_to(hashes, &mut |hash, _, bytes| {
            found.push((hash, bytes.to_vec()));
            Ok(())
        })?;
        Ok(found)
    }

    fn fetch_units_to(
        &self,
        hashes: &[[u8; 32]],
        accept: &mut dyn FnMut([u8; 32], StatedEncryption, &[u8]) -> cipherfs::core::Result<()>,
    ) -> cipherfs::core::Result<()> {
        if !self.store.content_available() {
            return Err(cipherfs::core::Error::ContentUnavailable);
        }
        // Only locator metadata is accumulated. Range bodies are borrowed by
        // CAS, and whole packs are authenticated to temporary disk storage.
        let mut pending = BTreeMap::new();
        for hash in hashes {
            if let Entry::Vacant(entry) = pending.entry(*hash) {
                entry.insert(self.locations(hash)?.0.into_iter());
            }
        }
        while !pending.is_empty() {
            // Try only one candidate per pending unit in each batch. A missing
            // old pack must not hide another locator published by a repack.
            let mut by_pack: BTreeMap<ObjectName, Vec<([u8; 32], UnitLocation)>> = BTreeMap::new();
            pending.retain(|hash, locations| {
                let Some(location) = locations.next() else {
                    return false;
                };
                by_pack
                    .entry(location.pack)
                    .or_default()
                    .push((*hash, location));
                true
            });
            let mut accept_once = |hash, encryption: UnitEncryption, bytes: &[u8]| {
                if pending.contains_key(&hash) {
                    accept(hash, Some(encryption), bytes)?;
                    pending.remove(&hash);
                }
                Ok(())
            };
            let mut packs = by_pack.into_iter();
            loop {
                let batch: Vec<_> = packs.by_ref().take(4).collect();
                if batch.is_empty() {
                    break;
                }
                if self.store.supports_range() {
                    // The first pack uses the reserved foreground slot. Hint
                    // only the next three; preparation retains no bodies, so
                    // CAS still receives and publishes one verified unit at a time.
                    for (pack, _) in batch.iter().skip(1) {
                        if self.cached(pack).is_none() {
                            self.store.prefetch_content(pack);
                        }
                    }
                }
                for (pack, units) in batch {
                    if self.store.supports_range() && self.cached(&pack).is_none() {
                        self.fetch_ranges(&pack, units, &mut accept_once)?;
                        continue;
                    }
                    for (hash, location) in units {
                        let locator = &self.locator;
                        if let UnitRead::Found(bytes) = self
                            .from_whole(&location, &mut |unit| {
                                locator.verify(&hash, location.encryption, unit)
                            })
                            .map_err(store_error)?
                        {
                            accept_once(hash, location.encryption, &bytes)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::sync::object_store::{DirectoryObjectStore, ObjectStoreLimits};

    #[test]
    fn restores_a_store_original_only_for_the_exact_position_and_hash()
    -> Result<(), Box<dyn std::error::Error>> {
        use cipherfs::core::index::{SegmentRef, container, segment};
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        vault.write_file("document", b"archived original")?;
        let (name, original) = vault
            .export_segments_since(&[])?
            .pop()
            .ok_or("missing fixture segment")?;
        let ObjectName::Segment {
            device, seq, hash, ..
        } = name
        else {
            return Err("unexpected fixture name".into());
        };
        assert_eq!(hash, segment::segment_hash(&original));
        let reference = SegmentRef { device, seq, hash };
        let directory = root.path().join("store");
        std::fs::create_dir(&directory)?;
        let store = Arc::new(DirectoryObjectStore::open(
            directory,
            ObjectStoreLimits::default(),
        )?);
        let id = crate::sync::VaultSyncEngine::new(&vault, store.as_ref()).store_id()?;
        let bytes = container::encode(&[&original])?;
        let name = ObjectName::segment_container(device, seq, seq, &bytes)?;
        store.put(&name, &mut bytes.as_slice())?;
        let source = store_content_source(&vault, store)?;
        assert_eq!(source.fetch_store_original(id, reference)?, Some(original));
        assert!(
            source
                .fetch_store_original(
                    id,
                    SegmentRef {
                        hash: [0; 32],
                        ..reference
                    }
                )?
                .is_none()
        );
        assert!(
            source
                .fetch_store_original(cipherfs::core::StoreId::random(), reference)?
                .is_none()
        );
        Ok(())
    }

    struct PreparingStore {
        inner: DirectoryObjectStore,
        events: Mutex<Vec<(bool, ObjectName)>>,
    }
    impl ObjectStore for PreparingStore {
        fn limits(&self) -> ObjectStoreLimits {
            self.inner.limits()
        }
        fn put(
            &self,
            name: &ObjectName,
            body: &mut dyn Read,
        ) -> crate::sync::ObjectStoreResult<crate::sync::PutResult> {
            self.inner.put(name, body)
        }
        fn get(&self, name: &ObjectName) -> crate::sync::ObjectStoreResult<Fetch> {
            self.inner.get(name)
        }
        fn list(
            &self,
            prefix: &str,
            after: Option<&str>,
            size: usize,
        ) -> crate::sync::ObjectStoreResult<crate::sync::ObjectPage> {
            self.inner.list(prefix, after, size)
        }
        fn delete(&self, name: &ObjectName) -> crate::sync::ObjectStoreResult<()> {
            self.inner.delete(name)
        }
        fn supports_range(&self) -> bool {
            true
        }
        fn prefetch_content(&self, name: &ObjectName) {
            self.events.lock().unwrap().push((true, *name));
        }
        fn get_range(
            &self,
            name: &ObjectName,
            offset: u64,
            length: u64,
        ) -> crate::sync::ObjectStoreResult<Fetch> {
            self.events.lock().unwrap().push((false, *name));
            self.inner.get_range(name, offset, length)
        }
    }

    #[test]
    fn batch_prepares_only_the_next_three_packs_and_delivers_verified_bodies_serially() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(PreparingStore {
            inner: DirectoryObjectStore::open(directory.path(), Default::default()).unwrap(),
            events: Default::default(),
        });
        let mut locations = Vec::new();
        let mut hashes = Vec::new();
        for index in 0..8 {
            let body = vec![index; 32];
            let pack = ObjectName::pack(
                cipherfs::core::index::DeviceId([7; 32]),
                index as u64 + 1,
                &body,
            )
            .unwrap();
            store.put(&pack, &mut body.as_slice()).unwrap();
            locations.push(UnitLocation {
                pack,
                offset_bytes: 0,
                length_bytes: body.len() as u64,
                encryption: encryption(1),
            });
            hashes.push(*blake3::hash(&body).as_bytes());
        }
        struct ByHash(Vec<([u8; 32], UnitLocation)>);
        impl UnitLocator for ByHash {
            fn verify(&self, unit: &[u8; 32], _: UnitEncryption, ciphertext: &[u8]) -> bool {
                blake3::hash(ciphertext).as_bytes() == unit
            }
            fn locate(&self, hash: &[u8; 32]) -> cipherfs::core::Result<Vec<UnitLocation>> {
                Ok(self
                    .0
                    .iter()
                    .filter(|(key, _)| key == hash)
                    .map(|(_, location)| *location)
                    .collect())
            }
        }
        let source = StoreContentSource::new(
            store.clone(),
            Arc::new(ByHash(
                hashes
                    .iter()
                    .copied()
                    .zip(locations.iter().copied())
                    .collect(),
            )),
            "prepared-packs".into(),
        );
        let mut seen = Vec::new();
        source
            .fetch_units_to(&hashes, &mut |hash, stated, bytes| {
                assert_eq!(blake3::hash(bytes).as_bytes(), &hash);
                assert_eq!(stated, Some(encryption(1)));
                seen.push(hash);
                Ok(())
            })
            .unwrap();
        assert_eq!(seen.len(), hashes.len());
        let expected: Vec<_> = locations
            .chunks(4)
            .flat_map(|batch| {
                batch
                    .iter()
                    .skip(1)
                    .map(|location| (true, location.pack))
                    .chain(batch.iter().map(|location| (false, location.pack)))
            })
            .collect();
        assert_eq!(*store.events.lock().unwrap(), expected);
        store.events.lock().unwrap().clear();
        let failed =
            source.fetch_units_to(&hashes, &mut |_, _, _| Err(cipherfs::core::Error::Aborted));
        assert!(matches!(failed, Err(cipherfs::core::Error::Aborted)));
        assert_eq!(
            *store.events.lock().unwrap(),
            expected[..4],
            "A failed sink must not read or prepare a later batch"
        );
    }

    fn encryption(epoch: u8) -> UnitEncryption {
        UnitEncryption {
            scheme: cipherfs::core::index::ContentScheme::CURRENT,
            epoch: cipherfs::core::index::KeyEpoch([epoch; 32]),
            subtree: cipherfs::core::index::SubtreeId::ROOT,
        }
    }

    struct Fixed(Vec<UnitLocation>);

    impl UnitLocator for Fixed {
        fn locate(&self, _unit: &[u8; 32]) -> cipherfs::core::Result<Vec<UnitLocation>> {
            Ok(self.0.clone())
        }
        /// Units are named by their bytes here; only epoch 1 or 2 bytes open.
        fn verify(&self, unit: &[u8; 32], encryption: UnitEncryption, ciphertext: &[u8]) -> bool {
            blake3::hash(ciphertext).as_bytes() == unit && encryption.epoch.0[0] <= 2
        }
    }

    #[test]
    fn a_unit_is_checked_and_stated_under_the_encryption_of_its_location() {
        let root = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap(),
        );
        let pack = b"first-unitsecond-unit";
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, pack).unwrap();
        store.put(&name, &mut &pack[..]).unwrap();
        let hash = *blake3::hash(b"second-unit").as_bytes();
        let at = |epoch| UnitLocation {
            pack: name,
            offset_bytes: 10,
            length_bytes: 11,
            encryption: encryption(epoch),
        };
        // The same bytes under an encryption they do not open under are
        // skipped; the next location's encryption is the one stated.
        let source = StoreContentSource::new(
            Arc::clone(&store),
            Arc::new(Fixed(vec![at(3), at(2)])),
            "stated".into(),
        );
        assert_eq!(
            source.fetch_unit(&hash).unwrap(),
            Some((Some(encryption(2)), b"second-unit".to_vec()))
        );
        let mut found = Vec::new();
        source
            .fetch_units_to(&[hash], &mut |unit, stated, bytes| {
                found.push((unit, stated, bytes.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            found,
            vec![(hash, Some(encryption(2)), b"second-unit".to_vec())]
        );
        // No location opens: the pack holds bytes that are not the unit.
        let refused =
            StoreContentSource::new(store, Arc::new(Fixed(vec![at(3)])), "refused".into());
        assert!(matches!(
            refused.fetch_unit(&hash),
            Err(cipherfs::core::Error::Corrupted(_))
        ));
    }

    #[test]
    fn an_unopened_scheme_is_never_fetched_and_reports_an_upgrade_only_without_another_copy() {
        let root = tempfile::tempdir().unwrap();
        let store = Arc::new(PreparingStore {
            inner: DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap(),
            events: Mutex::new(Vec::new()),
        });
        let readable = b"second-unit";
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, readable).unwrap();
        store.put(&name, &mut &readable[..]).unwrap();
        let unknown_pack = b"future-copy";
        let unknown_name =
            ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 2, unknown_pack).unwrap();
        store.put(&unknown_name, &mut &unknown_pack[..]).unwrap();
        let hash = *blake3::hash(readable).as_bytes();
        let future = |code| UnitEncryption {
            scheme: cipherfs::core::index::ContentScheme::from_code(code).unwrap(),
            ..encryption(1)
        };
        let unknown = |code| UnitLocation {
            pack: unknown_name,
            offset_bytes: 0,
            length_bytes: unknown_pack.len() as u64,
            encryption: future(code),
        };
        let known = UnitLocation {
            pack: name,
            offset_bytes: 0,
            length_bytes: readable.len() as u64,
            encryption: encryption(1),
        };
        let missing = UnitLocation {
            pack: ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 3, b"absent").unwrap(),
            offset_bytes: 0,
            length_bytes: 6,
            encryption: encryption(1),
        };
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        let source = |locations| {
            StoreContentSource::new(
                Arc::clone(&store_dyn),
                Arc::new(Fixed(locations)),
                "schemes".into(),
            )
        };
        let unknown_reads = || {
            store
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, pack)| *pack == unknown_name)
                .count()
        };
        // Only unopened copies, alone or beside a missing one: an upgrade
        // is needed, and the unopened pack is never requested.
        for locations in [
            vec![unknown(99)],
            vec![unknown(cipherfs::core::index::ContentScheme::MAX_CODE)],
            vec![unknown(99), missing.clone()],
            vec![missing.clone(), unknown(99)],
        ] {
            assert!(matches!(
                source(locations).fetch_unit(&hash),
                Err(cipherfs::core::Error::UnsupportedContentScheme(_))
            ));
        }
        // A readable copy wins in either order.
        for locations in [
            vec![unknown(99), known.clone()],
            vec![known.clone(), unknown(99)],
        ] {
            let source = source(locations);
            assert_eq!(
                source.fetch_unit(&hash).unwrap(),
                Some((Some(encryption(1)), readable.to_vec()))
            );
            let mut found = Vec::new();
            source
                .fetch_units_to(&[hash], &mut |unit, stated, bytes| {
                    found.push((unit, stated, bytes.to_vec()));
                    Ok(())
                })
                .unwrap();
            assert_eq!(found, vec![(hash, Some(encryption(1)), readable.to_vec())]);
        }
        assert_eq!(unknown_reads(), 0, "an unopened location was requested");
    }

    #[test]
    fn a_reader_check_sees_every_candidate_until_one_opens_as_the_unit() {
        let root = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap(),
        );
        let pack = b"first-unitsecond-unit";
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, pack).unwrap();
        store.put(&name, &mut &pack[..]).unwrap();
        let hash = *blake3::hash(b"second-unit").as_bytes();
        let at = |offset_bytes, length_bytes, encryption| UnitLocation {
            pack: name,
            offset_bytes,
            length_bytes,
            encryption,
        };
        let elsewhere = UnitEncryption {
            subtree: cipherfs::core::index::SubtreeId([1; 16]),
            ..encryption(1)
        };
        // A shorter copy that is not the unit, the unit's bytes stated under
        // another subtree, then the copy the reader opens.
        let source = StoreContentSource::new(
            Arc::clone(&store),
            Arc::new(Fixed(vec![
                at(0, 10, encryption(1)),
                at(10, 11, elsewhere),
                at(10, 11, encryption(2)),
            ])),
            "candidates".into(),
        );
        let mut offered = Vec::new();
        let found = source
            .fetch_unit_checked(&hash, &mut |stated, bytes| {
                offered.push((stated, bytes.len()));
                match stated {
                    Some(encryption)
                        if encryption.subtree == cipherfs::core::index::SubtreeId::ROOT
                            && blake3::hash(bytes).as_bytes() == &hash =>
                    {
                        Ok(stated)
                    }
                    _ => Err(cipherfs::core::Error::Corrupted("not the unit".into())),
                }
            })
            .unwrap();
        assert_eq!(found, Some((Some(encryption(2)), b"second-unit".to_vec())));
        // A refused range may be checked again from the whole pack.
        offered.dedup();
        assert_eq!(
            offered,
            vec![
                (Some(encryption(1)), 10),
                (Some(elsewhere), 11),
                (Some(encryption(2)), 11)
            ]
        );
        // Every candidate refused: the read reports corruption.
        assert!(matches!(
            source.fetch_unit_checked(&hash, &mut |_, _| Err(cipherfs::core::Error::Corrupted(
                "refused".into()
            ))),
            Err(cipherfs::core::Error::Corrupted(_))
        ));
    }

    #[test]
    fn batch_fetch_tries_a_later_pack_and_accepts_each_unit_once() {
        let root = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap(),
        );
        let pack = b"first-unitsecond-unit";
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, pack).unwrap();
        store.put(&name, &mut &pack[..]).unwrap();
        let hash = *blake3::hash(b"second-unit").as_bytes();
        let missing = UnitLocation {
            pack: ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, b"missing-unit")
                .unwrap(),
            offset_bytes: 0,
            length_bytes: 11,
            encryption: encryption(1),
        };
        let good = UnitLocation {
            pack: name,
            offset_bytes: 10,
            length_bytes: 11,
            encryption: encryption(2),
        };
        let source = StoreContentSource::new(
            store,
            Arc::new(Fixed(vec![missing, good, good])),
            "later-pack".into(),
        );
        let mut found = Vec::new();
        source
            .fetch_units_to(&[hash, hash], &mut |unit, _, bytes| {
                found.push((unit, bytes.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(found, vec![(hash, b"second-unit".to_vec())]);
        assert_eq!(
            source.fetch_ciphertext(&hash).unwrap(),
            Some(b"second-unit".to_vec())
        );
        let mut attempts = 0;
        let failed = source.fetch_units_to(&[hash, hash], &mut |_, _, _| {
            attempts += 1;
            Err(cipherfs::core::Error::ContentUnavailable)
        });
        assert!(matches!(
            failed,
            Err(cipherfs::core::Error::ContentUnavailable)
        ));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn missing_short_and_mismatched_packs_are_not_arrived_but_bad_units_are_corrupt() {
        let root = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default()).unwrap(),
        );
        let pack = b"first-unitsecond-unit".to_vec();
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &pack).unwrap();
        let unit = *blake3::hash(b"second-unit").as_bytes();
        let good = UnitLocation {
            pack: name,
            offset_bytes: 10,
            length_bytes: 11,
            encryption: encryption(1),
        };
        let source = StoreContentSource::new(
            Arc::clone(&store),
            Arc::new(Fixed(vec![good])),
            "test".into(),
        );
        assert_eq!(source.fetch_ciphertext(&unit).unwrap(), None);
        let path = root.path().join(name.to_string());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &pack[..15]).unwrap();
        assert_eq!(source.fetch_ciphertext(&unit).unwrap(), None);
        std::fs::write(&path, &pack).unwrap();
        assert_eq!(
            source.fetch_ciphertext(&unit).unwrap().unwrap(),
            b"second-unit"
        );
        // Same length, different bytes: the range mismatches and the whole
        // object does not match its name either, so it has not arrived.
        let mut replaced = pack.clone();
        replaced[12] ^= 1;
        std::fs::write(&path, &replaced).unwrap();
        assert_eq!(source.fetch_ciphertext(&unit).unwrap(), None);
        // A pack that matches its name but not the locator is corrupt.
        std::fs::write(&path, &pack).unwrap();
        let wrong = StoreContentSource::new(
            store,
            Arc::new(Fixed(vec![UnitLocation {
                offset_bytes: 9,
                ..good
            }])),
            "wrong".into(),
        );
        assert!(matches!(
            wrong.fetch_ciphertext(&unit),
            Err(cipherfs::core::Error::Corrupted(_))
        ));
    }
}
