//! Releasing checkpoint-covered copies of signed ordinary log segments.

use super::{Error, IndexRecord, Result, Table, TxRead, Vault, VaultInner, segment};
use crate::core::{
    DeviceId, StoreId,
    index::SegmentRef,
    storage::{anchor_archive, metadata_store::segment_key},
    wire::WireValue,
};

impl VaultInner {
    pub(super) fn archived_original(
        &self,
        tx: &impl TxRead,
        reference: SegmentRef,
        for_drop: bool,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(bytes) = super::full_storage::archived_original(tx, reference, for_drop)? {
            return Ok(Some(bytes));
        }
        // A store-only original may be unreachable during an offline export.
        // The installed checkpoint must then supply its validated contributions.
        if for_drop
            && crate::core::storage::checkpoint_sources::provenance(tx, reference)?.is_none()
        {
            return Ok(None);
        }
        let mut stores = Vec::new();
        tx.visit_raw(Table::StoreMarks, &[], None, |key, wire| {
            if key.len() != 49 {
                return Err(Error::Corrupted("Invalid store cursor key".into()));
            }
            if key[16] == 0
                && key[17..] == reference.device.0
                && u64::decode_wire(wire)? >= reference.seq
            {
                stores.push(StoreId(crate::core::helpers::try_bytes_into(&key[..16])?));
            }
            Ok(())
        })?;
        for store in stores {
            if let Some(bytes) = self.cas.fetch_store_original(store, reference)? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    pub(super) fn archived_original_at(
        &self,
        tx: &impl TxRead,
        device: DeviceId,
        seq: u64,
    ) -> Result<Option<Vec<u8>>> {
        let Some(anchor) = anchor_archive::head(tx)? else {
            return Ok(None);
        };
        if !anchor
            .proof
            .candidate
            .frontier
            .iter()
            .any(|tip| tip.device == device && seq <= tip.seq)
        {
            return Ok(None);
        }
        let Some(meta) = tx.segment_meta(&device, seq)? else {
            return Ok(None);
        };
        if tx.segment_hash(&device, seq)? != Some(meta.hash) {
            return Err(Error::Corrupted(
                "Archived source metadata differs from its accepted hash".into(),
            ));
        }
        self.archived_original(
            tx,
            SegmentRef {
                device,
                seq,
                hash: meta.hash,
            },
            false,
        )
    }
}

impl Vault {
    /// Drop up to `limit_count` ordinary signed copies covered by an admitted
    /// checkpoint and verified in this device's Full volumes or a confirmed
    /// store. Keep permanent chain hashes, metadata and authority originals.
    pub fn drop_checkpoint_covered_segments(&self, limit_count: usize) -> Result<usize> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            self.lock_inner()?
                .drop_checkpoint_covered_segments(limit_count)
        })
    }
}

impl VaultInner {
    pub(super) fn drop_compacted_projections(&self, now_epoch_ms: u64) -> Result<()> {
        const CURSOR: &[u8] = b"anchor-local-compaction-projection-cursor/v1";
        const PAGE_COUNT: usize = 64;
        {
            let tx = self.db.read()?;
            crate::core::storage::checkpoint_fence::check(&tx)?;
            if anchor_archive::head_header(&tx)?.is_none() {
                return Ok(());
            }
        }
        let tx = self.db.write()?;
        crate::core::storage::checkpoint_fence::check(&tx)?;
        let Some(head) = anchor_archive::head_header(&tx)? else {
            return Ok(());
        };
        let saved = tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, CURSOR, 128)?;
        let after = saved
            .as_deref()
            .and_then(|saved| saved.strip_prefix(&head.hash))
            .map(|bytes| {
                crate::core::helpers::try_bytes_into(bytes).map(crate::core::index::VersionId)
            })
            .transpose()?;
        let versions = anchor_archive::compacted_versions_page(&tx, head.hash, after, PAGE_COUNT)?;
        for id in versions.iter().copied() {
            crate::core::storage::entry_store::drop_compacted_projection(
                &tx,
                id,
                self.device_id,
                now_epoch_ms,
                |wire| {
                    let header = segment::peek_header(wire)?;
                    let key = self.index_keys.get(&header.epoch).ok_or_else(|| {
                        Error::Corrupted("Compacted source epoch is unavailable".into())
                    })?;
                    self.decode_index_segment(wire, key)
                },
            )?;
        }
        if let Some(last) = versions.last().filter(|_| versions.len() == PAGE_COUNT) {
            let cursor = [head.hash.as_slice(), &last.0].concat();
            tx.put_sealed(Table::Settings, CURSOR, &cursor)?;
        } else {
            tx.remove_raw(Table::Settings, CURSOR)?;
        }
        tx.commit()
    }

    pub(super) fn drop_checkpoint_covered_segments(&self, limit_count: usize) -> Result<usize> {
        if limit_count == 0 {
            return Ok(0);
        }
        let tx = self.db.read()?;
        crate::core::storage::checkpoint_fence::check(&tx)?;
        if crate::core::storage::anchor_conflicts::halted(&tx)? {
            return Err(Error::Locked(
                "Reclamation is halted by conflicting anchors".into(),
            ));
        }
        let Some(anchor) = anchor_archive::head(&tx)? else {
            return Ok(0);
        };
        const CURSOR: &[u8] = b"anchor-local-covered-segment-cursor/v1";
        let candidate = anchor.proof.candidate;
        let identity = candidate.hash()?;
        let cursor = tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, CURSOR, 256)?;
        let (device_index, mut visited_key) = match cursor.as_deref() {
            Some(cursor) if cursor.len() == 72 && cursor[..32] == identity => {
                let author = DeviceId(crate::core::helpers::try_bytes_into(&cursor[32..64])?);
                let index = candidate
                    .frontier
                    .binary_search_by_key(&author, |tip| tip.device)
                    .map_err(|_| {
                        Error::Corrupted("Local compaction cursor author is outside its cut".into())
                    })?;
                (index, cursor[32..].to_vec())
            }
            _ => (0, Vec::new()),
        };
        let base_frontier = if candidate.previous_anchor != self.trust_anchor.genesis_hash {
            Some(anchor_archive::frontier_for_anchor(
                &tx,
                candidate.previous_anchor,
            )?)
        } else {
            None
        };
        let mut drop_keys = Vec::new();
        let mut compacted_packets = std::collections::BTreeSet::new();
        let mut replayable_files = std::collections::BTreeMap::new();
        let mut remaining = limit_count.clamp(64, 256);
        let mut completed_pass = true;
        for tip in &candidate.frontier[device_index..] {
            if tx.segment_hash(&tip.device, tip.seq)? != Some(tip.hash) {
                continue;
            }
            let mut lower = segment_key(&tip.device, 1).to_vec();
            if visited_key.starts_with(&tip.device.0) {
                lower = visited_key.clone();
                lower.push(0);
            }
            let upper = tip
                .seq
                .checked_add(1)
                .map(|seq| segment_key(&tip.device, seq).to_vec())
                .unwrap_or_else(|| crate::core::helpers::prefix_end(&tip.device.0));
            let rows = tx.range_raw(
                Table::Segments,
                &lower,
                (!upper.is_empty()).then_some(upper.as_slice()),
                remaining,
            )?;
            remaining -= rows.len();
            for (key, wire) in rows {
                visited_key = key.clone();
                let header = segment::peek_header(&wire)?;
                let Some(epoch_key) = self.index_keys.get(&header.epoch) else {
                    continue;
                };
                let signed = self.decode_index_segment(&wire, epoch_key)?;
                let reference = SegmentRef {
                    device: signed.device,
                    seq: signed.seq,
                    hash: segment::segment_hash(&wire),
                };
                if reference.device == self.device_id
                    && tx
                        .get_raw(Table::Unpublished, &reference.seq.to_be_bytes())?
                        .is_some()
                {
                    continue;
                }
                // Other original carriers can be independently referenced
                // by permissions, finality, enrollment and return proofs.
                if signed.batch.is_some()
                    || signed.records.iter().any(|record| {
                        !matches!(
                            record,
                            IndexRecord::Version(_)
                                | IndexRecord::Manifest(_)
                                | IndexRecord::PackLocator(_)
                                | IndexRecord::SyncPosition(_)
                        )
                    })
                {
                    continue;
                }
                if tx.segment_hash(&reference.device, reference.seq)? != Some(reference.hash) {
                    return Err(Error::Corrupted(
                        "Covered segment differs from its accepted hash".into(),
                    ));
                }
                // A compacted projection may be dropped in a later maintenance
                // pass. Authority replay still needs this signed original after
                // that happens, including when its reference deadline is pending.
                let mut needed_for_replay = false;
                for record in &signed.records {
                    if let IndexRecord::Version(version) = record
                        && anchor_archive::compacted_version(&tx, identity, version.id)?
                    {
                        needed_for_replay = true;
                        break;
                    }
                }
                if needed_for_replay {
                    if reference.seq >= tip.seq {
                        continue;
                    }
                    let mut files = std::collections::BTreeSet::new();
                    let mut removable = true;
                    for record in &signed.records {
                        let IndexRecord::Version(version) = record else {
                            removable = false;
                            break;
                        };
                        if !anchor_archive::compacted_version(&tx, identity, version.id)?
                            || crate::core::storage::entry_store::location(&tx, &version.id)?
                                .is_some()
                        {
                            removable = false;
                            break;
                        }
                        files.insert(version.file);
                    }
                    if !removable {
                        continue;
                    }
                    for file in files {
                        let replayable = match replayable_files.get(&file) {
                            Some(&replayable) => replayable,
                            None => {
                                let versions =
                                    crate::core::storage::entry_store::file_inputs(&tx, &file)?;
                                let roots = super::devices::replay_anchored_roots(
                                    &tx,
                                    &versions,
                                    Some(file),
                                    |version| {
                                        Ok(self
                                            .membership
                                            .can_write_at(&version.device, version.seq))
                                    },
                                )?;
                                // Multiple entries can briefly produce competing heads.
                                // Their common base still needs its original carrier.
                                let replayable = roots
                                    .roots
                                    .get(&file)
                                    .is_some_and(|entries| entries.len() == 1);
                                replayable_files.insert(file, replayable);
                                replayable
                            }
                        };
                        if !replayable {
                            removable = false;
                            break;
                        }
                    }
                    if !removable {
                        continue;
                    }
                    compacted_packets.insert(key.clone());
                    drop_keys.push(key);
                    if drop_keys.len() == limit_count {
                        break;
                    }
                    continue;
                }
                if self.archived_original(&tx, reference, true)?.as_deref() == Some(wire.as_slice())
                {
                    drop_keys.push(key);
                }
                if drop_keys.len() == limit_count {
                    break;
                }
            }
            if remaining == 0 || drop_keys.len() == limit_count {
                completed_pass = false;
                break;
            }
        }
        drop(tx);
        let tx = self.db.write()?;
        for key in &drop_keys {
            let wire = tx.get_raw(Table::Segments, key)?.ok_or_else(|| {
                Error::Corrupted("Covered source disappeared before cleanup".into())
            })?;
            let header = segment::peek_header(&wire)?;
            let epoch_key = self
                .index_keys
                .get(&header.epoch)
                .ok_or_else(|| Error::Corrupted("Covered source epoch is unavailable".into()))?;
            let signed = self.decode_index_segment(&wire, epoch_key)?;
            let reference = SegmentRef {
                device: signed.device,
                seq: signed.seq,
                hash: segment::segment_hash(&wire),
            };
            if compacted_packets.contains(key) {
                if base_frontier.as_ref().is_some_and(|frontier| {
                    frontier
                        .binary_search_by_key(&signed.device, |tip| tip.device)
                        .ok()
                        .is_some_and(|index| signed.seq <= frontier[index].seq)
                }) {
                    crate::core::storage::source_clocks::record_compacted_metadata(
                        &tx,
                        reference,
                        &signed,
                        candidate.previous_anchor,
                        identity,
                    )?;
                }
                crate::core::storage::source_index::remove_compacted_version_hints(&tx, &signed)?;
                tx.remove_raw(Table::SegVersions, key)?;
            }
            crate::core::storage::event_originals::retain_before_packet_drop(&tx, key)?;
            tx.remove_raw(Table::Segments, key)?;
        }
        if completed_pass {
            tx.remove_raw(Table::Settings, CURSOR)?;
        } else {
            let value = [identity.as_slice(), &visited_key].concat();
            tx.put_sealed(Table::Settings, CURSOR, &value)?;
        }
        tx.commit()?;
        Ok(drop_keys.len())
    }
}
