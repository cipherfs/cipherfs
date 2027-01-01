//! Local pack producer primitives; shared publication requires signed slot records.

use super::*;
pub use crate::core::storage::pack_slots::{PackSlotReservation, PreparedPackSlot};

impl Vault {
    /// Exact admitted owner proof for a published physical pack identity.
    pub fn pack_slot_publication(
        &self,
        identity: crate::core::index::PackId,
    ) -> Result<Option<crate::core::index::SegmentRef>> {
        let inner = self.lock_inner()?;
        Ok(
            crate::core::storage::pack_slots::publication(&inner.db.read()?, identity)?
                .and_then(|(_, proof, _, active)| active.then_some(proof)),
        )
    }
    /// Sign the complete first catalogue and terminal slot binding atomically.
    pub fn publish_pack_slot(
        &self,
        prepared: PreparedPackSlot,
        locators: Vec<crate::core::index::PackLocator>,
    ) -> Result<()> {
        self.publish_pack_slots(vec![(prepared, locators)])
    }

    /// Publish many slots with as few owner segments as the segment budgets allow.
    /// Every slot is validated before any record is signed; each slot's records
    /// stay in one commit, and an already-published slot is skipped.
    pub fn publish_pack_slots(
        &self,
        slots: Vec<(PreparedPackSlot, Vec<crate::core::index::PackLocator>)>,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut inner = self.lock_inner()?;
            let mut seen = std::collections::HashSet::new();
            let mut batches: Vec<Vec<IndexRecord>> = Vec::new();
            let mut batch_units_count = 0usize;
            for (prepared, locators) in slots {
                if !seen.insert(prepared.pack_id) {
                    continue;
                }
                let Some(records) = slot_publication_records(&inner, prepared, locators)? else {
                    continue;
                };
                let units_count = records
                    .iter()
                    .map(|record| match record {
                        IndexRecord::PackLocator(locator) => locator.units().len(),
                        _ => 0,
                    })
                    .sum::<usize>();
                let fits = batches.last().is_some_and(|batch| {
                    batch.len() + records.len() <= MAX_RECORDS_PER_SEGMENT
                        && (batch_units_count + units_count) as u64
                            * PUBLICATION_UNIT_ESTIMATE_BYTES
                            <= MAX_SEGMENT_PAYLOAD_BYTES
                });
                if fits {
                    batch_units_count += units_count;
                    batches.last_mut().ok_or(Error::Aborted)?.extend(records);
                } else {
                    batch_units_count = units_count;
                    batches.push(records);
                }
            }
            for records in batches {
                inner.commit(records)?;
            }
            Ok(())
        })
    }

    /// Close an open owner slot permanently; publication cannot be abandoned.
    pub fn abandon_pack_slot(&self, reservation: PackSlotReservation) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            if reservation.owner() != inner.device_id {
                return Err(Error::InvalidConfig(
                    "Only a slot owner can abandon it".into(),
                ));
            }
            let tx = inner.db.write()?;
            crate::core::storage::pack_slots::abandon_local(&tx, reservation)?;
            tx.commit()
        })
    }

    /// Durably reserve a fresh owner slot before preparing remote ciphertext.
    pub fn reserve_pack_slot(&self) -> Result<PackSlotReservation> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
                return Err(Error::InvalidConfig(
                    "Revoked devices cannot allocate pack slots".into(),
                ));
            }
            let tx = inner.db.write()?;
            let reservation = crate::core::storage::pack_slots::reserve(&tx, inner.device_id)?;
            tx.commit()?;
            Ok(reservation)
        })
    }

    /// Recover this device's existing open slot without allocating or publishing.
    pub fn pack_slot_reservation(&self, slot: u64) -> Result<PackSlotReservation> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            crate::core::storage::pack_slots::reservation(&inner.db.read()?, inner.device_id, slot)
        })
    }

    /// Freeze exact ciphertext identity and unit catalogue in one local transaction.
    /// This preparation grants no remote sharing or deletion permission.
    pub fn prepare_pack_slot(
        &self,
        reservation: PackSlotReservation,
        hash: [u8; 32],
        length_bytes: u64,
        units_root: [u8; 32],
    ) -> Result<PreparedPackSlot> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            if reservation.owner() != inner.device_id
                || !inner.membership.is_authorized(&inner.device_id, u64::MAX)
            {
                return Err(Error::InvalidConfig(
                    "Pack preparation requires its authorized local owner".into(),
                ));
            }
            let tx = inner.db.write()?;
            let prepared = crate::core::storage::pack_slots::prepare(
                &tx,
                reservation,
                hash,
                length_bytes,
                units_root,
            )?;
            tx.commit()?;
            Ok(prepared)
        })
    }

    /// Read a known local slot's frozen preparation, if any.
    pub fn prepared_pack_slot(&self, slot: u64) -> Result<Option<PreparedPackSlot>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let reservation =
                crate::core::storage::pack_slots::reservation(&tx, inner.device_id, slot)?;
            crate::core::storage::pack_slots::prepared(&tx, reservation)
        })
    }
}

/// Conservative encoded size of one catalogue unit, for batching only.
const PUBLICATION_UNIT_ESTIMATE_BYTES: u64 = 64;

/// Validate one slot publication; `None` when the slot is already published.
pub(super) fn slot_publication_records(
    inner: &VaultInner,
    prepared: PreparedPackSlot,
    locators: Vec<crate::core::index::PackLocator>,
) -> Result<Option<Vec<IndexRecord>>> {
    for locator in &locators {
        if let crate::core::index::ObjectName::Pack { len, .. } = locator.pack {
            crate::core::index::PackId::check_size_limit(len)?;
        }
    }
    if prepared.pack_id.owner() != inner.device_id
        || locators.is_empty()
        || locators
            .iter()
            .any(|locator| locator.pack.pack_id() != Some(prepared.pack_id))
    {
        return Err(Error::InvalidConfig(
            "Pack publication requires its owner and exact catalogue".into(),
        ));
    }
    let locator = if locators.len() == 1 {
        locators.into_iter().next().ok_or(Error::Aborted)?
    } else {
        crate::core::index::PackLocator::from_units(
            crate::core::index::ObjectName::pack_slot(prepared.pack_id),
            locators
                .into_iter()
                .flat_map(|locator| locator.located_units().collect::<Vec<_>>()),
        )
    };
    if !locator.is_well_formed() {
        return Err(Error::InvalidConfig(
            "Pack publication requires its owner and exact catalogue".into(),
        ));
    }
    let root = crate::core::storage::checkpoint_pack::locator_root(prepared.pack_id, &locator)?;
    if root != prepared.units_root {
        return Err(Error::InvalidConfig(
            "Pack publication catalogue root differs".into(),
        ));
    }
    {
        let tx = inner.db.read()?;
        let reservation = crate::core::storage::pack_slots::reservation(
            &tx,
            inner.device_id,
            prepared.pack_id.slot(),
        )?;
        if crate::core::storage::pack_slots::prepared(&tx, reservation)? != Some(prepared) {
            return Err(Error::InvalidConfig(
                "Pack publication preparation differs".into(),
            ));
        }
        if let Some((_, _, _, active)) =
            crate::core::storage::pack_slots::publication(&tx, prepared.pack_id)?
        {
            if !active {
                return Err(Error::InvalidConfig(
                    "Pack publication is no longer authorized".into(),
                ));
            }
            return Ok(None);
        }
        let pending = crate::core::storage::pending::load(&tx, inner.device_id)?;
        for record in pending.records {
            if let IndexRecord::PackLocator(existing) = record
                && existing.pack.pack_id() == Some(prepared.pack_id)
            {
                let existing_root = crate::core::storage::checkpoint_pack::locator_root(
                    prepared.pack_id,
                    &existing,
                )?;
                if existing_root != prepared.units_root {
                    return Err(Error::Corrupted(
                        "Pending pack catalogue root differs".into(),
                    ));
                }
                return Ok(None);
            }
        }
        if crate::core::storage::pack_slots::state(&tx, reservation)? != 1 {
            return Err(Error::InvalidConfig("Pack slot is already terminal".into()));
        }
    }
    Ok(Some(vec![IndexRecord::PackLocator(locator)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_slot_registration_rejects_oversize_pack() -> Result<()> {
        use crate::core::index::{MAX_PACK_OBJECT_BYTES, ObjectName, PackLocator, UnitEncryption};

        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let slot = vault.reserve_pack_slot()?;
        let hash = [7; 32];
        let over = MAX_PACK_OBJECT_BYTES + 1;
        let error = vault
            .prepare_pack_slot(slot, hash, over, [4; 32])
            .expect_err("an oversized preparation must fail");
        assert!(error.to_string().contains("33554432"));
        assert!(vault.prepared_pack_slot(slot.slot())?.is_none());

        let prepared = vault.prepare_pack_slot(slot, hash, MAX_PACK_OBJECT_BYTES, [4; 32])?;
        let locator = PackLocator::single(
            ObjectName::Pack {
                owner: vault.device_id()?,
                slot: slot.slot(),
                hash,
                len: over,
            },
            UnitEncryption::TEST,
            vec![([5; 32], 0, 41)],
        );
        let error = vault
            .publish_pack_slot(prepared, vec![locator])
            .expect_err("an oversized publication must fail");
        assert!(error.to_string().contains("33554432"));
        assert!(vault.pack_slot_publication(prepared.pack_id)?.is_none());
        Ok(())
    }

    fn copy_fixture_tree(source: &std::path::Path, target: &std::path::Path) -> Result<()> {
        std::fs::create_dir(target)?;
        for entry in std::fs::read_dir(source)? {
            let entry = entry?;
            let to = target.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                copy_fixture_tree(&entry.path(), &to)?;
            } else {
                std::fs::copy(entry.path(), to)?;
            }
        }
        Ok(())
    }

    fn publish_fixture_pack(
        vault: &Vault,
        bytes: &[u8],
    ) -> Result<(PreparedPackSlot, crate::core::index::PackLocator)> {
        let slot = vault.reserve_pack_slot()?;
        let hash = *blake3::hash(bytes).as_bytes();
        let identity = crate::core::index::PackId::new(
            vault.device_id()?,
            slot.slot(),
            hash,
            bytes.len() as u64,
        )?;
        let locator = crate::core::index::PackLocator::single(
            crate::core::index::ObjectName::pack_slot(identity),
            crate::core::index::UnitEncryption::TEST,
            vec![(hash, 0, bytes.len() as u64)],
        );
        let prepared = vault.prepare_pack_slot(
            slot,
            hash,
            bytes.len() as u64,
            crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?,
        )?;
        vault.publish_pack_slot(prepared, vec![locator.clone()])?;
        vault.flush_pending_records()?;
        Ok((prepared, locator))
    }

    fn prepare_fixture_pack(
        vault: &Vault,
        bytes: &[u8],
    ) -> Result<(PreparedPackSlot, crate::core::index::PackLocator)> {
        let slot = vault.reserve_pack_slot()?;
        let hash = *blake3::hash(bytes).as_bytes();
        let identity = crate::core::index::PackId::new(
            vault.device_id()?,
            slot.slot(),
            hash,
            bytes.len() as u64,
        )?;
        let locator = crate::core::index::PackLocator::single(
            crate::core::index::ObjectName::pack_slot(identity),
            crate::core::index::UnitEncryption::TEST,
            vec![(hash, 0, bytes.len() as u64)],
        );
        let prepared = vault.prepare_pack_slot(
            slot,
            hash,
            bytes.len() as u64,
            crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?,
        )?;
        Ok((prepared, locator))
    }

    #[test]
    fn pending_pack_slot_retry_does_not_duplicate_the_terminal_record() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let (prepared, locator) = prepare_fixture_pack(&vault, &[19; 64])?;
        vault.publish_pack_slot(prepared, vec![locator.clone()])?;
        let pending = vault.pending_record_count()?;
        assert_eq!(pending, 1);
        vault.publish_pack_slot(prepared, vec![locator])?;
        assert_eq!(vault.pending_record_count()?, pending);
        vault.flush_pending_records()?;
        assert!(vault.pack_slot_publication(prepared.pack_id)?.is_some());
        vault.fsck(true)?;
        Ok(())
    }

    #[test]
    fn pack_slot_batch_publishes_in_one_segment_after_validating_every_slot() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let (published, published_locator) = publish_fixture_pack(&vault, &[7; 64])?;
        let fresh = (0..3u8)
            .map(|index| prepare_fixture_pack(&vault, &[index; 64]))
            .collect::<Result<Vec<_>>>()?;
        let before = vault.local_frontier()?;
        // One foreign catalogue rejects the whole batch before anything is signed.
        let mut invalid: Vec<_> = fresh
            .iter()
            .map(|(prepared, locator)| (*prepared, vec![locator.clone()]))
            .collect();
        invalid[1].1 = vec![fresh[0].1.clone()];
        assert!(vault.publish_pack_slots(invalid).is_err());
        assert_eq!(vault.local_frontier()?, before);
        let mut batch: Vec<_> = fresh
            .iter()
            .map(|(prepared, locator)| (*prepared, vec![locator.clone()]))
            .collect();
        batch.push((published, vec![published_locator]));
        batch.push(batch[0].clone());
        vault.publish_pack_slots(batch.clone())?;
        vault.flush_pending_records()?;
        let after = vault.local_frontier()?;
        let own = vault.device_id()?;
        let seq = |frontier: &[crate::core::index::SegmentRef]| {
            frontier
                .iter()
                .find(|entry| entry.device == own)
                .map_or(0, |entry| entry.seq)
        };
        assert_eq!(seq(&after), seq(&before) + 1);
        for (prepared, _) in &fresh {
            assert_eq!(
                vault
                    .pack_slot_publication(prepared.pack_id)?
                    .map(|p| p.seq),
                Some(seq(&after))
            );
        }
        // Retrying an already-published batch signs nothing.
        vault.publish_pack_slots(batch)?;
        assert_eq!(vault.local_frontier()?, after);
        vault.fsck(true)?;
        Ok(())
    }

    #[test]
    fn pack_slot_terminal_source_only_retries_its_original_position() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let (prepared, locator) = publish_fixture_pack(&vault, &[31; 64])?;
        let before = vault.local_frontier()?;
        {
            let mut inner = vault.lock_inner()?;
            let original =
                crate::core::storage::pack_slots::publication(&inner.db.read()?, prepared.pack_id)?
                    .unwrap();
            let tx = inner.db.write()?;
            assert_eq!(
                crate::core::storage::pack_slots::publish(
                    &tx,
                    prepared.pack_id,
                    prepared.units_root,
                    original.1,
                    original.2
                )?,
                prepared.intern_id
            );
            let mut later = original.1;
            later.seq += 1;
            assert!(
                crate::core::storage::pack_slots::publish(
                    &tx,
                    prepared.pack_id,
                    prepared.units_root,
                    later,
                    original.2
                )
                .is_err()
            );
            tx.commit()?;
            // The ordinary source factory and private preflight agree that the
            // immutable owner terminal cannot move to a newly signed position.
            assert!(
                inner
                    .commit(vec![IndexRecord::PackLocator(locator)])
                    .is_err()
            );
        }
        assert_eq!(vault.local_frontier()?, before);
        vault.fsck(true)?;
        Ok(())
    }

    #[test]
    fn pack_slot_late_first_locator_rejected() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let (_, locator) = publish_fixture_pack(&vault, &[17; 64])?;
        let before = vault.local_frontier()?;
        let mut late = locator.clone();
        late.groups[0].units[0].0 = [42; 32];
        assert!(vault.publish_pack_locators(vec![late]).is_err());
        assert_eq!(vault.local_frontier()?, before);
        let mut moved = locator.clone();
        moved.groups[0].units[0].1 = 1;
        moved.groups[0].units[0].2 -= 1;
        assert!(vault.publish_pack_locators(vec![moved]).is_err());
        assert_eq!(vault.local_frontier()?, before);
        assert!(vault.publish_pack_locators(vec![locator.clone()]).is_err());
        assert_eq!(
            vault
                .pack_locator_index()?
                .locate(&locator.units()[0].0)?
                .len(),
            1
        );
        vault.close()?;
        let vault = Vault::open(root.path(), "password")?;
        assert_eq!(
            vault
                .pack_locator_index()?
                .locate(&locator.units()[0].0)?
                .len(),
            1
        );
        let mut late = locator;
        late.groups[0].units[0].0 = [42; 32];
        assert!(vault.publish_pack_locators(vec![late]).is_err());
        vault.fsck(false)?;
        Ok(())
    }

    #[test]
    fn pack_same_hash_different_slot_confirmation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let (first, a) = publish_fixture_pack(&vault, &[17; 64])?;
        let (second, b) = publish_fixture_pack(&vault, &[17; 64])?;
        assert_eq!(first.pack_id.hash(), second.pack_id.hash());
        assert_ne!(first.pack_id.slot(), second.pack_id.slot());
        assert_ne!(a.pack, b.pack);
        let store = crate::core::index::StoreId([1; 16]);
        vault.mark_store_packs(&store, &[a.pack])?;
        assert!(vault.store_has_pack(&store, &a.pack)?);
        assert!(!vault.store_has_pack(&store, &b.pack)?);
        assert!(!vault.store_has_pack(&crate::core::index::StoreId([2; 16]), &a.pack)?);
        vault.close()?;
        let vault = Vault::open(root.path(), "password")?;
        assert!(vault.store_has_pack(&store, &a.pack)?);
        assert!(!vault.store_has_pack(&store, &b.pack)?);
        vault.fsck(false)?;
        Ok(())
    }

    #[test]
    fn pack_id_remap_reverse_intern_order() -> Result<()> {
        let root = tempfile::tempdir()?;
        let a = Vault::create(root.path().join("a"), "password")?;
        let pending = PendingDevice::new("reverse-slot-order")?;
        let enrollment = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(
            root.path().join("b"),
            "password",
            &enrollment,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        let (pa, _) = publish_fixture_pack(&a, &[19; 64])?;
        let (pb, _) = publish_fixture_pack(&b, &[19; 64])?;
        for (_, bytes) in a.export_segments_since(&[])? {
            b.import_segment(&bytes)?;
        }
        for (_, bytes) in b.export_segments_since(&[])? {
            a.import_segment(&bytes)?;
        }
        {
            let ai = a.lock_inner()?;
            let bi = b.lock_inner()?;
            let at = ai.db.read()?;
            let bt = bi.db.read()?;
            assert_eq!(
                crate::core::storage::pack_slots::intern_id(&at, pa.pack_id)?,
                Some(1)
            );
            assert_eq!(
                crate::core::storage::pack_slots::intern_id(&at, pb.pack_id)?,
                Some(2)
            );
            assert_eq!(
                crate::core::storage::pack_slots::intern_id(&bt, pa.pack_id)?,
                Some(2)
            );
            assert_eq!(
                crate::core::storage::pack_slots::intern_id(&bt, pb.pack_id)?,
                Some(1)
            );
        }
        assert_eq!(a.known_pack_locators()?, b.known_pack_locators()?);
        a.fsck(false)?;
        b.fsck(false)?;
        Ok(())
    }

    #[test]
    fn store_content_confirmation_is_separate_from_index_offer() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = Vault::create(root.path(), "password")?;
        source.write_file("body", b"content has not reached the store")?;
        source.flush_pending_records()?;
        let store = crate::core::index::StoreId([9; 16]);
        let marks = source
            .local_frontier()?
            .iter()
            .map(|entry| (entry.device, entry.seq))
            .collect();
        source.set_store_marks(&store, &marks)?;
        assert_eq!(source.store_marks(&store)?, marks);
        assert!(source.store_content_marks(&store)?.is_empty());
        assert_eq!(source.only_local_versions()?.len(), 1);
        let version = source.head("body")?.version;
        assert!(
            !source
                .version_availability(&version)?
                .contains(&Holder::Store(store))
        );
        source.set_store_content_marks(&store, &marks)?;
        assert_eq!(source.store_content_marks(&store)?, marks);
        assert!(source.only_local_versions()?.is_empty());
        assert!(
            source
                .version_availability(&version)?
                .contains(&Holder::Store(store))
        );
        source.close()?;
        let source = Vault::open(root.path(), "password")?;
        assert_eq!(source.store_marks(&store)?, marks);
        assert_eq!(source.store_content_marks(&store)?, marks);
        Ok(())
    }

    #[test]
    fn remote_pack_tail_crosses_rounds_and_prepared_bytes_survive_reopen() -> Result<()> {
        struct ClockMs(std::sync::atomic::AtomicU64);
        impl Clock for ClockMs {
            fn now_ms(&self) -> u64 {
                self.0.load(std::sync::atomic::Ordering::SeqCst)
            }
        }
        let root = tempfile::tempdir()?;
        let clock = Arc::new(ClockMs(std::sync::atomic::AtomicU64::new(100)));
        let source = Vault::create_with_clock(root.path(), "password", clock.clone())?;
        source.set_role(crate::core::Role::Partial)?;
        // Incompressible bodies keep their stored lengths: 24 + 40, 40 + 40.
        let mut body = [0; 64];
        blake3::Hasher::new()
            .update(b"remote pack tail")
            .finalize_xof()
            .fill(&mut body);
        let (a, first) = source.seal_unit_for_test(&body[..24])?;
        let (b, second) = source.seal_unit_for_test(&body[24..])?;
        let before = source.local_frontier()?;
        assert!(source.append_remote_pack_unit(a, &first)?.is_empty());
        assert!(source.flush_remote_pack(false)?.is_none());
        source.create_directory("segment-barrier")?;
        source.flush_pending_records()?;
        assert_ne!(source.local_frontier()?, before);
        assert!(source.remote_pack_contains(&a)?);
        assert!(source.append_remote_pack_unit(b, &second)?.is_empty());
        assert!(source.pending_remote_packs(1)?.is_empty());
        clock
            .0
            .store(3_600_100, std::sync::atomic::Ordering::SeqCst);
        let prepared = source.flush_remote_pack(false)?.ok_or(Error::Aborted)?;
        assert_eq!(prepared.prepared.pack_id.slot(), 1);
        assert_eq!(prepared.locator.units(), vec![(a, 0, 64), (b, 64, 80)]);
        let bytes = [first.as_slice(), second.as_slice()].concat();
        assert_eq!(source.prepared_remote_pack_bytes(&prepared)?, bytes);
        source.close()?;
        let source = Vault::open(root.path(), "password")?;
        assert_eq!(source.pending_remote_packs(1)?, vec![prepared.clone()]);
        assert_eq!(source.prepared_remote_pack_bytes(&prepared)?, bytes);
        source.publish_pack_slot(prepared.prepared, vec![prepared.locator.clone()])?;
        source.flush_pending_records()?;
        let store = crate::core::index::StoreId([3; 16]);
        assert!(
            source
                .complete_remote_pack_upload(&prepared, &store)
                .is_err()
        );
        source.mark_store_packs(&store, &[prepared.locator.pack])?;
        source.complete_remote_pack_upload(&prepared, &store)?;
        assert!(source.pending_remote_packs(1)?.is_empty());
        source.fsck(false)?;
        Ok(())
    }

    #[test]
    fn pack_slot_flush_and_terminal_publication() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = Vault::create(root.path().join("source"), "password")?;
        let pending = PendingDevice::new("published-slot-peer")?;
        let enrollment = source.enroll_device(&pending.request()?)?;
        let peer = pending.complete(
            root.path().join("peer"),
            "password",
            &enrollment,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        let before = source.local_frontier()?;
        source.write_file("body", b"durable slot publication body")?;
        let unit = source.content_units("body")?[0];
        let bytes = source.get_cached_ciphertext(&unit)?.ok_or(Error::Aborted)?;
        let reservation = source.reserve_pack_slot()?;
        assert_eq!(source.local_frontier()?, before);
        assert_eq!(source.pending_record_count()?, 1);
        let identity = crate::core::index::PackId::new(
            source.device_id()?,
            reservation.slot(),
            *blake3::hash(&bytes).as_bytes(),
            bytes.len() as u64,
        )?;
        let locator = crate::core::index::PackLocator::single(
            crate::core::index::ObjectName::pack_slot(identity),
            crate::core::index::UnitEncryption::TEST,
            vec![(unit, 0, bytes.len() as u64)],
        );
        let prepared = source.prepare_pack_slot(
            reservation,
            identity.hash(),
            identity.length_bytes(),
            crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?,
        )?;
        source.publish_pack_slot(prepared, vec![locator.clone()])?;
        source.flush_pending_records()?;
        assert_eq!(source.pending_record_count()?, 0);
        let published = source.local_frontier()?;
        source.publish_pack_slot(prepared, vec![locator.clone()])?;
        assert_eq!(source.local_frontier()?, published);
        assert!(source.abandon_pack_slot(reservation).is_err());
        let abandoned = source.reserve_pack_slot()?;
        source.abandon_pack_slot(abandoned)?;
        assert!(
            source
                .prepare_pack_slot(
                    abandoned,
                    identity.hash(),
                    identity.length_bytes(),
                    prepared.units_root
                )
                .is_err()
        );
        for (_, segment) in source.export_segments_since(&[])? {
            peer.import_segment(&segment)?;
        }
        assert!(peer.known_pack_locators()?.contains(&locator));
        peer.add_content_source(source.cached_ciphertext_source()?)?;
        peer.fetch_missing_content()?;
        assert_eq!(peer.read_file("body")?, b"durable slot publication body");
        source.fsck(true)?;
        peer.fsck(true)?;
        source.close()?;
        if let Some(path) = std::env::var_os("CIPHERFS_SLOT_PUBLISHED_FIXTURE_PATH") {
            copy_fixture_tree(&root.path().join("source"), &std::path::PathBuf::from(path))?;
        }
        let source = Vault::open(root.path().join("source"), "password")?;
        assert_eq!(
            source.prepared_pack_slot(reservation.slot())?,
            Some(prepared)
        );
        assert!(source.abandon_pack_slot(reservation).is_err());
        assert!(
            source
                .prepare_pack_slot(
                    abandoned,
                    identity.hash(),
                    identity.length_bytes(),
                    prepared.units_root
                )
                .is_err()
        );
        assert_eq!(source.reserve_pack_slot()?.slot(), abandoned.slot() + 1);
        Ok(())
    }

    #[test]
    fn local_pack_slots_survive_reopen_and_freeze_exact_bytes_and_catalogue() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let slot = vault.reserve_pack_slot()?;
        assert_eq!(slot.slot(), 1);
        assert!(vault.prepared_pack_slot(slot.slot())?.is_none());
        let prepared = vault.prepare_pack_slot(slot, [3; 32], 4096, [4; 32])?;
        assert_eq!(prepared.pack_id.to_bytes().len(), 80);
        assert_eq!(prepared.pack_id.owner(), vault.device_id()?);
        assert_eq!(prepared.pack_id.slot(), 1);
        assert_eq!(
            vault.prepare_pack_slot(slot, [3; 32], 4096, [4; 32])?,
            prepared
        );
        assert!(
            vault
                .prepare_pack_slot(slot, [5; 32], 4096, [4; 32])
                .is_err()
        );
        assert!(
            vault
                .prepare_pack_slot(slot, [3; 32], 4097, [4; 32])
                .is_err()
        );
        assert!(
            vault
                .prepare_pack_slot(slot, [3; 32], 4096, [5; 32])
                .is_err()
        );
        vault.close()?;
        let vault = Vault::open(root.path(), "password")?;
        assert_eq!(vault.prepared_pack_slot(1)?, Some(prepared));
        assert_eq!(vault.pack_slot_reservation(1)?, slot);
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            let tentative = crate::core::storage::pack_slots::reserve(&tx, inner.device_id)?;
            assert_eq!(tentative.slot(), 2);
            // An internal uncommitted reservation must leave neither allocation row.
        }
        let next = vault.reserve_pack_slot()?;
        assert_eq!(next.slot(), 2);
        let second = vault.prepare_pack_slot(next, [3; 32], 4096, [4; 32])?;
        assert_ne!(second.pack_id, prepared.pack_id);
        assert_ne!(second.intern_id, prepared.intern_id);
        vault.fsck(false)?;
        vault.close()?;
        if let Some(path) = std::env::var_os("CIPHERFS_SLOT_SCHEMA_FIXTURE_PATH") {
            let path = std::path::PathBuf::from(path);
            std::fs::create_dir(&path)?;
            std::fs::copy(
                root.path().join("metadata.redb"),
                path.join("metadata.redb"),
            )?;
        }
        Ok(())
    }
}
