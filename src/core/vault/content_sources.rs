//! Serving locally held ciphertext and fetching content from connected sources.

use super::*;
use crate::core::index::{ObjectName, PackLocator, StoreId};
use crate::core::storage::UnitLocation;
use crate::core::storage::metadata_store::{
    LocationRule, segment_key, store_pack_key, unit_locations,
};

/// Lock-free lookup of where units live in remote packs, for content
/// sources that run while the vault lock may be held. Revoked on close.
#[derive(Clone)]
pub struct PackLocatorIndex {
    db: std::sync::Weak<crate::core::storage::kv::KvDatabase>,
    crypto: std::sync::Weak<crate::core::storage::local_crypto::LocalCrypto>,
    access_live: Arc<super::AccessState>,
    /// The local store holds the unit keys of every epoch now held (refreshed
    /// on rotation, cleared on lock): a unit is named by its plaintext, so
    /// only they can check fetched bytes.
    /// Weak, like the database: the index must not keep a closed vault open.
    cas: std::sync::Weak<crate::core::storage::ContentAddressedStorage>,
}

impl PackLocatorIndex {
    /// Accept bytes only when they decrypt to the named unit under exactly
    /// `encryption`, the encryption of the location they were read from.
    pub fn verify(
        &self,
        unit: &[u8; 32],
        encryption: crate::core::index::UnitEncryption,
        ciphertext: &[u8],
    ) -> Result<()> {
        self.access_live.check()?;
        self.cas
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?
            .verify_unit(unit, Some(encryption), ciphertext)
            .map(drop)
    }

    /// Every known pack location of a unit (any store may hold the pack),
    /// except the packs an admitted anchor lets go.
    pub fn locate(&self, unit: &[u8; 32]) -> Result<Vec<UnitLocation>> {
        self.locate_with(unit, LocationRule::Reader)
    }

    /// The locations a writer may rely on: not the packs of any fence this
    /// device holds, whether or not an anchor admitted them yet.
    pub fn locate_for_writer(&self, unit: &[u8; 32]) -> Result<Vec<UnitLocation>> {
        self.locate_with(unit, LocationRule::Writer)
    }

    fn locate_with(&self, unit: &[u8; 32], rule: LocationRule) -> Result<Vec<UnitLocation>> {
        self.access_live.check()?;
        let db = self
            .db
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
        let crypto = self
            .crypto
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
        let locations = unit_locations(&db, &crypto, unit, rule)?;
        self.access_live.check()?;
        Ok(locations)
    }
}

/// Revocable, lock-free view of this device's directory/volume configuration. It holds
/// neither the vault owner nor its database or local sealing key alive.
#[derive(Clone)]
pub struct VolumeStoreConfigSource {
    index: PackLocatorIndex,
}
impl VolumeStoreConfigSource {
    /// Read the current local directory or volume location without the vault mutex.
    pub fn location(&self, id: StoreId) -> Result<Option<crate::core::storage::StoreLocation>> {
        self.index.access_live.check()?;
        let db = self
            .index
            .db
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
        let crypto = self
            .index
            .crypto
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
        let location =
            crate::core::storage::local_policy::volume_location_snapshot(&db, &crypto, id)?;
        self.index.access_live.check()?;
        Ok(location)
    }
    /// Whether closing or sealing revoked this view.
    pub fn is_closed(&self) -> bool {
        self.index.access_live.check().is_err()
            || self.index.db.strong_count() == 0
            || self.index.crypto.strong_count() == 0
    }
}

struct CachedCiphertextSource {
    cas: std::sync::Weak<ContentAddressedStorage>,
    access_live: Arc<super::AccessState>,
}

impl crate::core::storage::CiphertextSource for CachedCiphertextSource {
    fn fetch_ciphertext(&self, hash_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        self.access_live.check()?;
        let cas = self
            .cas
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
        let bytes = cas.get_cached_chunk(hash_bytes)?;
        self.access_live.check()?;
        Ok(bytes)
    }

    /// Held bytes are opened once to state their encryption to the peer, so
    /// a held copy that does not open is never served; the next held copy is.
    fn fetch_unit(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<(crate::core::storage::StatedEncryption, Vec<u8>)>> {
        self.access_live.check()?;
        let cas = self
            .cas
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
        let found = cas.get_cached_unit(hash)?;
        self.access_live.check()?;
        Ok(found)
    }
}

pub(super) fn stage_store_packs(
    tx: &WriteTx<'_>,
    store: &StoreId,
    packs: &[ObjectName],
) -> Result<()> {
    for pack in packs {
        let identity = pack
            .pack_id()
            .ok_or_else(|| Error::InvalidConfig("Expected a complete pack identity".into()))?;
        let intern_id =
            crate::core::storage::pack_slots::intern_id(tx, identity)?.ok_or_else(|| {
                Error::InvalidConfig("Pack must be prepared before store confirmation".into())
            })?;
        tx.put_sealed(
            Table::StorePacks,
            &store_pack_key(store, intern_id),
            &identity.length_bytes(),
        )?;
    }
    Ok(())
}

impl Vault {
    /// Transport configuration lookup that can run while a content read holds
    /// the vault mutex, and is revoked with the existing content-access lease.
    pub fn volume_store_config_source(&self) -> Result<VolumeStoreConfigSource> {
        Ok(VolumeStoreConfigSource {
            index: self.pack_locator_index()?,
        })
    }
    /// Units with their plaintext lengths in body order, keeping each
    /// retained version separate for confirmation.
    pub fn segment_version_units(
        &self,
        device: &DeviceId,
        seq: u64,
    ) -> Result<Vec<(FileId, Vec<([u8; 32], u32)>)>> {
        let mut versions = Vec::new();
        self.visit_segment_versions(device, seq, |version| {
            if let Some(body) = version.content() {
                versions.push((
                    version.file,
                    body.units
                        .iter()
                        .map(|unit| (unit.id, unit.plain_len))
                        .collect(),
                ));
            }
            Ok(())
        })?;
        Ok(versions)
    }

    /// Lookup of unit locations in remote packs, usable without the vault lock.
    pub fn pack_locator_index(&self) -> Result<PackLocatorIndex> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            Ok(PackLocatorIndex {
                db: inner.db.shared(),
                crypto: inner.db.shared_crypto()?,
                access_live: inner.content_access_live.clone(),
                cas: Arc::downgrade(&inner.cas),
            })
        })
    }

    fn visit_segment_versions(
        &self,
        device: &DeviceId,
        seq: u64,
        mut visit: impl FnMut(&VersionRecord) -> Result<()>,
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let key = segment_key(device, seq);
        let mut bytes = tx
            .get_plain::<Vec<u8>>(Table::Segments, &key)?
            .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &key)?)
            .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &key)?);
        if bytes.is_none() {
            bytes = inner.archived_original_at(&tx, *device, seq)?;
        }
        let anchor = crate::core::storage::anchor_archive::head_header(&tx)?;
        let mut add = |record: &IndexRecord| -> Result<()> {
            for version in
                crate::core::storage::metadata_store::version_records(std::slice::from_ref(record))
            {
                if tx.retired(&version.id)?.is_some() {
                    continue;
                }
                if let Some(anchor) = &anchor
                    && crate::core::storage::anchor_archive::compacted_version(
                        &tx,
                        anchor.hash,
                        version.id,
                    )?
                {
                    continue;
                }
                visit(version)?;
            }
            Ok(())
        };
        if let Some(bytes) = bytes {
            let header = segment::peek_header(&bytes)?;
            let index_key = inner
                .index_keys
                .get(&header.epoch)
                .ok_or_else(|| Error::Corrupted("Segment uses an unknown key epoch".into()))?;
            let decoded = inner.decode_index_segment(&bytes, index_key)?;
            for record in &decoded.records {
                add(record)?;
            }
        } else {
            let reference = crate::core::index::SegmentRef {
                device: *device,
                seq,
                hash: tx
                    .segment_hash(device, seq)?
                    .ok_or_else(|| Error::not_found("segment"))?,
            };
            if crate::core::storage::source_clocks::anchored_source(&tx, reference)?.is_some() {
                return crate::core::storage::checkpoint_merge::visit_source_originals(
                    &tx,
                    reference,
                    |original| {
                        super::checkpoint_publication::active_contribution(
                            &inner,
                            &tx,
                            reference,
                            original.ordinal,
                        )?;
                        add(&original.record(
                            tx.crypto().version_file(),
                            &crate::core::storage::manifest_pages::TxPages(&tx),
                        )?)
                    },
                );
            }
            let source = super::checkpoint_publication::active_source(&inner, &tx, reference)?;
            let position = crate::core::storage::metadata_store::segment_key(device, seq);
            for ordinal in 0..source.record_count() {
                // Page records are carried by digest, not as originals; the
                // author root commits exactly which ordinals have one.
                if crate::core::storage::checkpoint_contributions::original_at(
                    &tx, &position, ordinal,
                )?
                .is_none()
                {
                    continue;
                }
                let input = super::checkpoint_publication::active_contribution(
                    &inner, &tx, reference, ordinal,
                )?;
                let original = source.record_with_file(
                    input.kind,
                    &input.contribution,
                    tx.crypto().version_file(),
                    &crate::core::storage::manifest_pages::TxPages(&tx),
                )?;
                add(original.record())?;
            }
        }
        Ok(())
    }

    /// Distinct (unit, plaintext length) of the retained versions of one held
    /// segment. A stored copy's length depends on its scheme; its locator
    /// gives it.
    pub fn segment_units(&self, device: &DeviceId, seq: u64) -> Result<Vec<([u8; 32], u32)>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut seen = std::collections::BTreeSet::new();
            let mut units = Vec::new();
            self.visit_segment_versions(device, seq, |version| {
                for unit in version.content().map_or(&[][..], |body| &body.units) {
                    if seen.insert(unit.id) {
                        units.push((unit.id, unit.plain_len));
                    }
                }
                Ok(())
            })?;
            crate::core::audit::scope::results(units.len() as u64);
            Ok(units)
        })
    }

    /// Authenticated file associations of one segment, including historical
    /// versions, with each unit's plaintext length.
    pub fn segment_file_units(
        &self,
        device: &DeviceId,
        seq: u64,
    ) -> Result<Vec<(FileId, Vec<([u8; 32], u32)>)>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut files = std::collections::BTreeMap::<
                FileId,
                std::collections::BTreeMap<[u8; 32], u32>,
            >::new();
            self.visit_segment_versions(device, seq, |version| {
                let units = files.entry(version.file).or_default();
                for unit in version.content().map_or(&[][..], |body| &body.units) {
                    if units
                        .insert(unit.id, unit.plain_len)
                        .is_some_and(|len| len != unit.plain_len)
                    {
                        return Err(Error::Corrupted("Authenticated unit lengths differ".into()));
                    }
                }
                Ok(())
            })?;
            Ok(files
                .into_iter()
                .map(|(file, units)| (file, units.into_iter().collect()))
                .collect())
        })
    }

    /// Batch-fetch locally missing units, given with their plaintext lengths,
    /// from content sources (best effort). A fetched copy may be no longer
    /// than [`crate::core::index::UnitRef::stored_len_bound`]; its exact
    /// length is whatever its source's locator says.
    pub fn prefetch_units(&self, units: &[([u8; 32], u32)]) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let cas = Arc::clone(&self.lock_inner()?.cas);
            let units: Vec<([u8; 32], u64)> = units
                .iter()
                .map(|(hash, plain_len)| {
                    (
                        *hash,
                        crate::core::index::UnitRef {
                            id: *hash,
                            plain_len: *plain_len,
                        }
                        .stored_len_bound(),
                    )
                })
                .collect();
            cas.prefetch_chunks(&units)
        })
    }

    /// Publish where units live in remote packs, in one own segment (or batch).
    /// Repeat existing admitted immutable ranges. First catalogues must use
    /// publish_pack_slot, atomically with their owner-authored terminal binding.
    pub fn publish_pack_locators(&self, locators: Vec<PackLocator>) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            if locators.iter().any(|locator| !locator.is_well_formed()) {
                return Err(Error::Other("Malformed pack locator".into()));
            }
            let mut inner = self.lock_inner()?;
            // Validate before durable queue admission; sealing happens later.
            {
                let tx = inner.db.write()?;
                for locator in &locators {
                    tx.put_pack_locator(locator)?;
                }
            }
            inner
                .commit(locators.into_iter().map(IndexRecord::PackLocator).collect())
                .map(drop)
        })
    }

    /// Whether `store` is known to hold `pack`.
    pub fn store_has_pack(&self, store: &StoreId, pack: &ObjectName) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let Some(identity) = pack.pack_id() else {
                return Ok(false);
            };
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let Some(intern_id) = crate::core::storage::pack_slots::intern_id(&tx, identity)?
            else {
                return Ok(false);
            };
            Ok(
                tx.get_sealed::<u64>(Table::StorePacks, &store_pack_key(store, intern_id))?
                    == Some(identity.length_bytes()),
            )
        })
    }

    /// Remember exact confirmed slot identities independently for each store.
    pub fn mark_store_packs(&self, store: &StoreId, packs: &[ObjectName]) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.write()?;
            stage_store_packs(&tx, store, packs)?;
            tx.commit()
        })
    }

    /// A local-only ciphertext server, revoked on close.
    pub fn cached_ciphertext_source(
        &self,
    ) -> Result<Arc<dyn crate::core::storage::CiphertextSource>> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            Ok(Arc::new(CachedCiphertextSource {
                cas: Arc::downgrade(&inner.cas),
                access_live: inner.content_access_live.clone(),
            })
                as Arc<dyn crate::core::storage::CiphertextSource>)
        })
    }

    /// Encrypt plaintext as one unit of this vault under the current epoch,
    /// without storing it: for tests and tools that need genuine units.
    #[doc(hidden)]
    pub fn seal_unit_for_test(&self, plaintext: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
        let inner = self.lock_inner()?;
        let keys = inner.subtree_unit_keys(crate::core::index::SubtreeId::ROOT)?;
        let (unit, _, ciphertext) = keys.seal(inner.current_epoch, plaintext.to_vec())?;
        Ok((unit.id, ciphertext))
    }

    /// Whether `ciphertext` opens as the shared unit `unit` of the root subtree.
    #[doc(hidden)]
    pub fn unit_opens_for_test(&self, unit: &[u8; 32], ciphertext: &[u8]) -> Result<bool> {
        let inner = self.lock_inner()?;
        let keys = inner.subtree_unit_keys(crate::core::index::SubtreeId::ROOT)?;
        Ok(keys.check(unit, ciphertext).is_ok())
    }

    /// A peer can serve only ciphertext it already holds, without recursive fetches.
    pub fn get_cached_ciphertext(&self, hash_bytes: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let cas = Arc::clone(&self.lock_inner()?.cas);
            cas.get_cached_chunk(hash_bytes)
        })
    }

    /// Replace runtime content sources.
    pub fn set_content_source(
        &self,
        source: Arc<dyn crate::core::storage::CiphertextSource>,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.lock_inner()?.cas.set_content_source(Some(source))
        })
    }

    /// Add a runtime content source, keeping previously connected ones.
    pub fn add_content_source(
        &self,
        source: Arc<dyn crate::core::storage::CiphertextSource>,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.lock_inner()?.cas.add_content_source(source)
        })
    }

    #[cfg(feature = "sync")]
    pub(crate) fn remove_content_source(
        &self,
        source: &Arc<dyn crate::core::storage::CiphertextSource>,
    ) -> Result<()> {
        self.lock_inner()?.cas.remove_content_source(source)
    }

    /// Ciphertext hashes of the shown file's units, in order.
    pub fn content_units(&self, path: &str) -> Result<Vec<[u8; 32]>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let result: Result<Vec<[u8; 32]>> = (|| {
                let inner = self.lock_inner()?;
                let path = existing_path(&inner, path)?;
                let located = inner.locate_or_not_found(&path)?;
                Ok(located.body()?.units.iter().map(|unit| unit.id).collect())
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Whether every unit of the shown file is held locally.
    pub fn is_content_cached(&self, path: &str) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let path = existing_path(&inner, path)?;
            let located = inner.locate_or_not_found(&path)?;
            for unit in &located.body()?.units {
                if !inner.cas.has_cached_chunk(&unit.id)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }
}

impl Vault {
    /// Transfer metadata for a frozen catalogue already admitted by the index.
    pub fn published_pack_preparation(
        &self,
        locator: PackLocator,
    ) -> Result<Option<crate::core::PreparedRemotePack>> {
        let Some(identity) = locator.pack.pack_id() else {
            return Ok(None);
        };
        let inner = self.lock_inner()?;
        let Some((prepared, _, _, true)) =
            crate::core::storage::pack_slots::publication(&inner.db.read()?, identity)?
        else {
            return Ok(None);
        };
        if crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?
            != prepared.units_root
        {
            return Err(Error::Corrupted("Published pack catalogue differs".into()));
        }
        Ok(Some(crate::core::PreparedRemotePack {
            prepared,
            locator,
            file: None,
        }))
    }

    /// Full committed pack inventories known from the shared index.
    pub fn known_pack_locators(&self) -> Result<Vec<PackLocator>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let result: Result<Vec<PackLocator>> = (|| {
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                known_pack_locators_at_tx(&tx)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }
}

pub(super) fn known_pack_locators_at_tx(tx: &impl TxRead) -> Result<Vec<PackLocator>> {
    type Located = (
        Vec<crate::core::index::UnitEncryption>,
        Vec<crate::core::index::CatalogueUnit>,
    );
    let mut packs: BTreeMap<crate::core::index::PackId, Located> = BTreeMap::new();
    crate::core::storage::unit_index::visit_all_ranges(tx, |unit, intern_id, value| {
        let identity = crate::core::storage::pack_slots::identity(tx, intern_id)?;
        if crate::core::storage::pack_slots::publication(tx, identity)?
            .is_none_or(|(_, _, _, active)| !active)
        {
            return Ok(());
        }
        let (encryptions, units) = match packs.entry(identity) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert((
                crate::core::storage::pack_slots::encryptions(tx, intern_id)?,
                Vec::new(),
            )),
        };
        let encryption = *encryptions
            .get(value.group as usize)
            .ok_or_else(|| Error::Corrupted("Pack range names an unknown encryption".into()))?;
        units.push((unit, value.offset_bytes, value.length_bytes, encryption));
        Ok(())
    })?;
    Ok(packs
        .into_iter()
        .map(|(identity, (_, mut units))| {
            units.sort_unstable_by_key(|entry| (entry.3, entry.0));
            PackLocator::from_units(ObjectName::pack_slot(identity), units)
        })
        .collect())
}

impl Vault {
    /// Filter queued upload units against current retirement state. A unit shared
    /// with any unretired version remains required even when another reference retires.
    pub fn unretired_units(
        &self,
        hashes: &[[u8; 32]],
    ) -> Result<std::collections::HashSet<[u8; 32]>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            unretired_units_locked(&inner, hashes)
        })
    }
}

// Reuse the existing retirement projection while the caller holds the vault
// mutex, so abandoning a retry cannot race a cancellation or new live reference.
pub(super) fn unretired_units_locked(
    inner: &VaultInner,
    hashes: &[[u8; 32]],
) -> Result<std::collections::HashSet<[u8; 32]>> {
    let tx = inner.db.read()?;
    let mut wanted: std::collections::HashSet<_> = hashes.iter().copied().collect();
    if crate::core::index::retirement::retirements(&tx)?.is_empty() {
        return Ok(wanted);
    }
    let retired =
        crate::core::index::retirement::effective(&tx, inner.device_id, inner.clock.now_ms())?;
    let mut dead = std::collections::HashSet::new();
    for id in retired.keys() {
        if let Some(version) = tx.version(id)? {
            if let Some(body) = version.record.content() {
                dead.extend(
                    body.units
                        .iter()
                        .map(|u| u.id)
                        .filter(|h| wanted.contains(h)),
                );
            }
        }
    }
    if dead.is_empty() {
        return Ok(wanted);
    }
    for (_, version) in tx.all_versions()? {
        if !retired.contains_key(&version.record.id) {
            if let Some(body) = version.record.content() {
                for unit in &body.units {
                    dead.remove(&unit.id);
                }
            }
        }
    }
    wanted.retain(|h| !dead.contains(h));
    Ok(wanted)
}
