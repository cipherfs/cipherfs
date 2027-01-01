//! Optional, encrypted, derived disk placement. Shared records never depend on this table.
use super::*;
use crate::core::StoreId;
use crate::core::storage::kv::KvTableError;

struct VolumeForgetWire(Vec<u8>);

impl crate::core::wire::WireValue for VolumeForgetWire {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.0.clone())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        Ok(Self(bytes.to_vec()))
    }
}

fn key(store: StoreId, file: FileId) -> [u8; 32] {
    let mut key = [0; 32];
    key[..16].copy_from_slice(&store.0);
    key[16..].copy_from_slice(&file.0);
    key
}

impl Vault {
    /// A sealed local resume record for a bound volume-forget transition.
    /// The bytes are the encoded `LocalVolumeForgetIntent` owned by volume maintenance.
    pub fn volume_forget_intent(&self, store: StoreId) -> Result<Option<Vec<u8>>> {
        let inner = self.lock_inner()?;
        let key = [b"volume-forget/v1/".as_slice(), &store.0].concat();
        Ok(inner
            .db
            .read()?
            .get_sealed::<VolumeForgetWire>(Table::Settings, &key)?
            .map(|value| value.0))
    }

    /// Persist the complete transition before any volume descriptor is replaced.
    pub fn set_volume_forget_intent(&self, store: StoreId, intent: &[u8]) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let key = [b"volume-forget/v1/".as_slice(), &store.0].concat();
        tx.put_sealed(Table::Settings, &key, &VolumeForgetWire(intent.to_vec()))?;
        tx.commit()
    }

    /// Clear a finished transition after configuration and derived-state cleanup.
    pub fn clear_volume_forget_intent(&self, store: StoreId) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let key = [b"volume-forget/v1/".as_slice(), &store.0].concat();
        tx.remove_raw(Table::Settings, &key)?;
        tx.commit()
    }

    /// Remove a stale local path identity after its detached volume is forgotten.
    pub fn forget_volume_path(&self, store: StoreId, path: &std::path::Path) -> Result<()> {
        let path = path
            .to_str()
            .filter(|_| path.is_absolute())
            .ok_or_else(|| Error::InvalidConfig("Invalid volume path".into()))?;
        let key = [
            b"volume-path/v1/".as_slice(),
            &store.0,
            blake3::hash(path.as_bytes()).as_bytes(),
        ]
        .concat();
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        tx.remove_raw(Table::Settings, &key)?;
        tx.commit()
    }

    /// Last reconciled online member set, encrypted and local to this device.
    pub fn volume_online_members(&self, store: StoreId) -> Result<Option<RemotePackPlacement>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let key = [b"volume-online/v1/".as_slice(), &store.0].concat();
        tx.get_sealed(Table::Settings, &key)
    }

    /// Forget physical delivery confirmations after a disk set changes. Metadata
    /// offers and signed history remain intact; normal Full sync rechecks bodies.
    pub fn invalidate_volume_content(&self, members: &RemotePackPlacement) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let store = members.store_id;
        for device in super::sync::read_store_marks(&tx, &store, true)?.keys() {
            let key = [&store.0[..], &[1], &device.0].concat();
            tx.remove_raw(Table::StoreMarks, &key)?;
        }
        let mut end = store.0.to_vec();
        end.extend_from_slice(&[255; 17]);
        loop {
            let rows = tx.range_raw(Table::StorePacks, &store.0, Some(&end), 128)?;
            if rows.is_empty() {
                break;
            }
            for (key, _) in rows {
                tx.remove_raw(Table::StorePacks, &key)?;
            }
        }
        let key = [b"volume-online/v1/".as_slice(), &store.0].concat();
        tx.put_sealed(Table::Settings, &key, members)?;
        tx.commit()
    }

    /// Record a grown online member set without touching delivery confirmations.
    pub fn remember_volume_online_members(&self, members: &RemotePackPlacement) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let key = [b"volume-online/v1/".as_slice(), &members.store_id.0].concat();
        tx.put_sealed(Table::Settings, &key, members)?;
        tx.commit()
    }

    /// Read an explicit sticky placement hint.
    /// A sole configured write volume needs no per-file hint.
    pub fn volume_placement(
        &self,
        store: StoreId,
        file: FileId,
    ) -> Result<Option<RemotePackPlacement>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        match tx.native().open_table(Table::VolumePlacement.definition()) {
            Ok(_) => (),
            Err(KvTableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(Error::database(error.to_string())),
        }
        let value =
            tx.get_sealed::<RemotePackPlacement>(Table::VolumePlacement, &key(store, file))?;
        if value.as_ref().is_some_and(|value| value.store_id != store) {
            return Err(Error::Corrupted(
                "Cached volume placement store differs".into(),
            ));
        }
        Ok(value)
    }

    /// Replace a disposable placement only after the volume backend selected it.
    pub fn set_volume_placement(
        &self,
        file: FileId,
        placement: &RemotePackPlacement,
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        tx.put_sealed(
            Table::VolumePlacement,
            &key(placement.store_id, file),
            placement,
        )?;
        tx.commit()
    }

    /// Replace several disposable placements in one commit, skipping unchanged
    /// rows. Returns how many rows changed.
    pub fn set_volume_placements(
        &self,
        placements: &[(FileId, RemotePackPlacement)],
    ) -> Result<u64> {
        if placements.is_empty() {
            return Ok(0);
        }
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        // Opening through a write transaction also creates the optional empty table.
        tx.coordinated_transaction()?
            .open_table(Table::VolumePlacement.definition())
            .map_err(|error| Error::database(error.to_string()))?;
        let mut changed = 0;
        for (file, placement) in placements {
            let key = key(placement.store_id, *file);
            if tx
                .get_sealed::<RemotePackPlacement>(Table::VolumePlacement, &key)?
                .as_ref()
                != Some(placement)
            {
                tx.put_sealed(Table::VolumePlacement, &key, placement)?;
                changed += 1;
            }
        }
        if changed == 0 {
            return Ok(0);
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Discard a group's derived map without changing any logical or physical object.
    pub fn clear_volume_placements(&self, store: StoreId) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        // Opening through a write transaction also creates the optional empty table.
        tx.coordinated_transaction()?
            .open_table(Table::VolumePlacement.definition())
            .map_err(|error| Error::database(error.to_string()))?;
        let mut end = store.0.to_vec();
        end.extend_from_slice(&[255; 17]);
        loop {
            let rows = tx.range_raw(Table::VolumePlacement, &store.0, Some(&end), 128)?;
            if rows.is_empty() {
                break;
            }
            for (key, _) in rows {
                tx.remove_raw(Table::VolumePlacement, &key)?;
            }
        }
        tx.commit()
    }

    /// Remember physical identities while roots are online, so an absent member
    /// can later be detached without guessing which configured mount it used.
    pub fn remember_volume_paths(
        &self,
        store: StoreId,
        paths: &[(std::path::PathBuf, StoreId)],
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        let mut changed = Vec::new();
        {
            let tx = inner.db.read()?;
            for (path, id) in paths {
                let path = path
                    .to_str()
                    .filter(|_| path.is_absolute())
                    .ok_or_else(|| Error::InvalidConfig("Invalid volume path".into()))?;
                let key = [
                    b"volume-path/v1/".as_slice(),
                    &store.0,
                    blake3::hash(path.as_bytes()).as_bytes(),
                ]
                .concat();
                if tx.get_sealed::<Vec<u8>>(Table::Settings, &key)?.as_deref() != Some(&id.0) {
                    changed.push((key, id.0.to_vec()));
                }
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        let tx = inner.db.write()?;
        for (key, id) in changed {
            tx.put_sealed(Table::Settings, &key, &id)?;
        }
        tx.commit()
    }

    /// A cached root identity is local only and is never a substitute for checking
    /// the descriptor when the physical root becomes available again.
    pub fn volume_path_id(
        &self,
        store: StoreId,
        path: &std::path::Path,
    ) -> Result<Option<StoreId>> {
        let path = path
            .to_str()
            .filter(|_| path.is_absolute())
            .ok_or_else(|| Error::InvalidConfig("Invalid volume path".into()))?;
        let key = [
            b"volume-path/v1/".as_slice(),
            &store.0,
            blake3::hash(path.as_bytes()).as_bytes(),
        ]
        .concat();
        let inner = self.lock_inner()?;
        inner
            .db
            .read()?
            .get_sealed::<Vec<u8>>(Table::Settings, &key)?
            .map(|bytes| crate::core::helpers::try_bytes_into(&bytes).map(StoreId))
            .transpose()
    }

    /// File identities and diagnostic paths from one bounded page of retained
    /// shared versions. The vault lock is held for this page only, so writers
    /// interleave with a long walk; a file with several versions can recur.
    pub fn volume_files_page(
        &self,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<(FileId, String)>, Option<Vec<u8>>)> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let (versions, cursor) =
            crate::core::storage::entry_store::version_page(&tx, after, limit)?;
        let mut files = Vec::new();
        for version in versions {
            if tx.retired(&version.record.id)?.is_none() {
                let path = if version.record.path.is_empty() {
                    format!("object/{}", version.record.file)
                } else {
                    version.record.path.clone()
                };
                files.push((version.record.file, path));
            }
        }
        Ok((files, cursor))
    }

    /// File identities and diagnostic paths across all retained shared versions.
    pub fn volume_files(&self) -> Result<Vec<(FileId, String)>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let mut files = std::collections::BTreeMap::new();
        tx.visit_versions(|_, version| {
            if tx.retired(&version.record.id)?.is_none() {
                let path = if version.record.path.is_empty() {
                    format!("object/{}", version.record.file)
                } else {
                    version.record.path.clone()
                };
                files.insert(version.record.file, path);
            }
            Ok(())
        })?;
        Ok(files.into_iter().collect())
    }

    /// Retained shared files owning a unit, from the authenticated occurrence index.
    pub fn volume_unit_files(&self, hash: &[u8; 32]) -> Result<Vec<FileId>> {
        use crate::core::storage::reference_store::{Owner, decode};
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let mut end = hash.to_vec();
        end.extend_from_slice(&[255; 38]);
        let mut files = std::collections::BTreeSet::new();
        crate::core::storage::reference_store::visit_occurrences(
            &tx,
            hash,
            Some(&end),
            |key, row| {
                let (actual, owner, ordinal) = decode(key, &row)?;
                if actual != *hash {
                    return Err(Error::Corrupted("Unit occurrence prefix differs".into()));
                }
                if let Owner::Shared(version) = owner {
                    if tx.retired(&version)?.is_none() {
                        let version = tx
                            .version(&version)?
                            .ok_or_else(|| Error::Corrupted("Unit owner version missing".into()))?;
                        let unit = version
                            .record
                            .content()
                            .and_then(|body| body.units.get(ordinal as usize));
                        if unit.is_none_or(|unit| unit.id != *hash) {
                            return Err(Error::Corrupted(
                                "Unit occurrence disagrees with signed body".into(),
                            ));
                        }
                        files.insert(version.record.file);
                    }
                }
                Ok(())
            },
        )?;
        Ok(files.into_iter().collect())
    }

    /// Distinct units with their plaintext lengths across all retained active
    /// versions of one file. A selected volume must hold this complete set,
    /// including historical bodies; space is reserved by each unit's stored
    /// length bound, and actual placement follows packs and locators.
    pub fn volume_file_units(&self, file: FileId) -> Result<Vec<([u8; 32], u32)>> {
        let (reader, access) = {
            let inner = self.lock_inner()?;
            (inner.db.weak_reader()?, inner.content_access_live.clone())
        };
        access.check()?;
        reader.with_read_tx(|tx| {
            #[cfg(test)]
            concurrency_tests::after_snapshot();
            access.check()?;
            let mut units = std::collections::BTreeMap::new();
            for input in crate::core::storage::entry_store::file_inputs(tx, &file)? {
                access.check()?;
                if tx.retired(&input.record.id)?.is_some()
                    || tx.version(&input.record.id)?.is_none()
                {
                    continue;
                }
                for unit in input
                    .record
                    .content()
                    .map_or(&[][..], |body| body.units.as_slice())
                {
                    if units
                        .insert(unit.id, unit.plain_len)
                        .is_some_and(|len| len != unit.plain_len)
                    {
                        return Err(Error::Corrupted("Authenticated unit lengths differ".into()));
                    }
                }
            }
            access.check()?;
            Ok(units.into_iter().collect())
        })
    }
}

#[cfg(test)]
mod concurrency_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn volume_configuration_source_is_lock_free_and_revoked_on_close() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        let location = crate::core::storage::StoreLocation::Volumes {
            volumes: vec![crate::core::storage::VolumeConfig::new(
                root.path().join("disk"),
            )],
            copies: 1,
        };
        let id = StoreId([9; 16]);
        vault.add_store(crate::core::storage::StoreConfig {
            creation_layout: None,
            id,
            location: location.clone(),
            name_encoding: crate::core::ObjectNameEncoding::CURRENT,
            credential_ref: None,
        })?;
        let source = vault.volume_store_config_source()?;
        {
            let _inner = vault.lock_inner()?;
            assert_eq!(source.location(id)?, Some(location));
        }
        vault.close()?;
        assert!(source.is_closed());
        assert!(source.location(id).is_err());
        Ok(())
    }

    #[test]
    fn segment_file_associations_retain_history_and_match_the_existing_unit_view() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.write_file("a", b"older authenticated body")?;
        let first = vault.head("a")?;
        let old_units = vault.content_units("a")?;
        vault.write_file("b", b"another file in the batch")?;
        let (device, seq) = {
            let mut inner = vault.lock_inner()?;
            inner.flush_pending_records()?;
            let tx = inner.db.read()?;
            let version = tx.version(&first.version)?.ok_or(Error::Aborted)?;
            (version.device, version.seq)
        };
        vault.write_file("a", b"new current body")?;
        let files = vault.segment_file_units(&device, seq)?;
        let units = files
            .iter()
            .find(|(file, _)| *file == first.file)
            .ok_or(Error::Aborted)?
            .1
            .clone();
        assert!(
            old_units
                .iter()
                .all(|hash| units.iter().any(|(unit, _)| unit == hash))
        );
        let mut expected = vault.segment_units(&device, seq)?;
        expected.sort();
        expected.dedup();
        let mut actual = files
            .into_iter()
            .flat_map(|(_, units)| units)
            .collect::<Vec<_>>();
        actual.sort();
        actual.dedup();
        assert_eq!(actual, expected);
        Ok(())
    }

    #[test]
    fn absent_optional_map_reopens_and_is_disposable_without_touching_history() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "pw")?;
        vault.write_file("history", b"old body")?;
        let file = vault.head("history")?.file;
        let old = vault.content_units("history")?;
        vault.write_file("history", b"new body")?;
        let new = vault.content_units("history")?;
        let store = StoreId([4; 16]);
        assert_eq!(vault.volume_placement(store, file)?, None);
        let placement = RemotePackPlacement::new(store, vec![StoreId([5; 16]), StoreId([6; 16])])?;
        vault.set_volume_placement(file, &placement)?;
        assert_eq!(
            vault.volume_placement(store, file)?,
            Some(placement.clone())
        );
        let units = vault.volume_file_units(file)?;
        assert!(
            old.iter()
                .chain(&new)
                .all(|hash| units.iter().any(|(unit, _)| unit == hash))
        );
        assert_eq!(units.len(), 2);
        vault.close()?;
        let vault = Vault::open(&path, "pw")?;
        assert_eq!(vault.volume_placement(store, file)?, Some(placement));
        vault.clear_volume_placements(store)?;
        assert_eq!(vault.volume_placement(store, file)?, None);
        assert_eq!(vault.file_history("history")?.len(), 2);
        assert_eq!(vault.read_file("history")?, b"new body");
        assert_eq!(vault.volume_file_units(file)?, units);
        vault.fsck(true)?;
        Ok(())
    }
}

#[cfg(test)]
mod volume_forget_wire_tests {
    use super::*;
    use crate::core::wire::WireValue;

    #[test]
    fn stores_direct_intent_bytes_without_wrapper() -> Result<()> {
        let wire = vec![0x12, 0x10]
            .into_iter()
            .chain([7; 16])
            .collect::<Vec<_>>();
        let value = VolumeForgetWire::decode_wire(&wire)?;
        assert_eq!(value.encode_wire()?, wire);
        Ok(())
    }
}
