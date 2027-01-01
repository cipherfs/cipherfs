//! Explicit streaming checks of authenticated metadata and cached ciphertext.

use super::*;
pub use crate::core::storage::fsck::FsckReport;
use crate::core::storage::metadata_store::StoredVersion;
use std::cell::RefCell;
use std::time::Duration;

fn verify_comparison_carrier(
    inner: &VaultInner,
    tx: &crate::core::storage::metadata_store::ReadTx<'_>,
    version: &StoredVersion,
    value: &crate::core::wire::metadata_generated::LocalVersionComparison,
) -> Result<()> {
    let device = DeviceId(crate::core::helpers::try_bytes_into(&value.author)?);
    let epoch = KeyEpoch(crate::core::helpers::try_bytes_into(&value.key_epoch)?);
    if !inner.membership.is_authorized(&device, value.sequence) {
        return Err(Error::Corrupted(
            "Comparison source is no longer authorized".into(),
        ));
    }
    let pending = crate::core::storage::pending::state(tx)?;
    let (original, time_ms, key_epoch) =
        if device == inner.device_id
            && pending.record_count != 0
            && pending.planned_sequence == value.sequence
        {
            let batch = crate::core::storage::pending::load(tx, inner.device_id)?;
            let ordinal = value.ordinal as usize;
            (
                batch.bodies.get(ordinal).cloned().ok_or_else(|| {
                    Error::Corrupted("Comparison pending position is missing".into())
                })?,
                batch
                    .commits
                    .get(ordinal)
                    .ok_or_else(|| Error::Corrupted("Comparison pending commit is missing".into()))?
                    .commit_time_ms,
                crate::core::storage::pending::epoch(&batch.state)?,
            )
        } else {
            let key = crate::core::storage::metadata_store::segment_key(&device, value.sequence);
            let mut bytes = tx
                .get_plain::<Vec<u8>>(Table::Segments, &key)?
                .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &key)?)
                .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &key)?);
            if bytes.is_none() {
                bytes = inner.archived_original_at(tx, device, value.sequence)?;
            }
            if let Some(bytes) = bytes {
                let index_key = inner
                    .index_keys
                    .get(&epoch)
                    .ok_or_else(|| Error::Corrupted("Comparison index key is missing".into()))?;
                let source = inner.decode_index_segment(&bytes, index_key)?;
                if source.device != device || source.seq != value.sequence {
                    return Err(Error::Corrupted(
                        "Comparison source position differs".into(),
                    ));
                }
                (
                    source.record_body(value.ordinal as usize)?.clone(),
                    source.record_commit(value.ordinal as usize)?.commit_time_ms,
                    source.epoch,
                )
            } else {
                let reference = crate::core::index::SegmentRef {
                    device,
                    seq: value.sequence,
                    hash: tx.segment_hash(&device, value.sequence)?.ok_or_else(|| {
                        Error::Corrupted("Comparison source hash is missing".into())
                    })?,
                };
                let item = super::checkpoint_publication::active_contribution(
                    inner,
                    tx,
                    reference,
                    value.ordinal,
                )?;
                let (source, _) = crate::core::storage::checkpoint_sources::read(tx, reference)?;
                let original = source.record_with_file(
                    item.kind,
                    &item.contribution,
                    tx.crypto().version_file(),
                    &crate::core::storage::manifest_pages::TxPages(tx),
                )?;
                (
                    original.original().clone(),
                    original.commit().commit_time_ms,
                    source.key_epoch(),
                )
            }
        };
    let record = crate::core::wire::records::decode_record_with_file(
        &original,
        device,
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
    )?;
    if key_epoch != epoch
        || time_ms != value.time_epoch_ms
        || !matches!(record, crate::core::index::IndexRecord::Version(ref actual) if actual == &version.record)
    {
        return Err(Error::Corrupted(
            "Comparison facts differ from their authenticated original".into(),
        ));
    }
    Ok(())
}

fn verify_version_carrier(
    inner: &VaultInner,
    tx: &crate::core::storage::metadata_store::ReadTx<'_>,
    version: &StoredVersion,
) -> Result<()> {
    if crate::core::storage::pending::contains_source(tx, inner.device_id, version)? {
        return Ok(());
    }
    let key = crate::core::storage::metadata_store::segment_key(&version.device, version.seq);
    let mut bytes = tx
        .get_plain::<Vec<u8>>(Table::Segments, &key)?
        .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &key)?)
        .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &key)?);
    if bytes.is_none() {
        bytes = inner.archived_original_at(tx, version.device, version.seq)?;
    }
    let Some(bytes) = bytes else {
        return super::checkpoint_publication::active_version(inner, tx, version);
    };
    let index_key = inner
        .index_keys
        .get(&version.epoch)
        .ok_or_else(|| Error::Corrupted("Retained version index key is missing".into()))?;
    let decoded = inner.decode_index_segment(&bytes, index_key)?;
    if decoded.device != version.device
        || decoded.seq != version.seq
        || decoded.epoch != version.epoch
        || decoded
            .record_commit(version.ordinal as usize)?
            .commit_time_ms
            != version.time_ms
        || decoded.record_body(version.ordinal as usize)? != &version.original_record_body
    {
        return Err(Error::Corrupted(
            "Retained original differs from its signed carrier".into(),
        ));
    }
    Ok(())
}

impl Vault {
    /// Like [`Vault::fsck`], but its metadata scans fail with `Error::Aborted`
    /// once `cancelled` is set, releasing the vault lock early. A cancelled
    /// check changes no vault data.
    pub fn fsck_cancellable(
        &self,
        verify_data: bool,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<FsckReport> {
        crate::core::cancellation::scoped(cancelled, || self.fsck(verify_data))
    }

    /// Stream authenticated local owners, signed carriers and durable reference counts.
    /// Missing Partial cache content is reported without fetching. With `verify_data`,
    /// cached ciphertext hashes are checked using a fixed 64 KiB buffer.
    ///
    /// The check reads one metadata snapshot and takes the vault lock only in
    /// short slices, so file access on a mounted vault keeps running. A failure
    /// is confirmed by a second pass that holds the lock throughout, so a
    /// change made between slices is never reported as corruption.
    pub fn fsck(&self, verify_data: bool) -> Result<FsckReport> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            match self.fsck_pass(verify_data, Some(fsck_lock_slice())) {
                // Cancelled or sealed: a second pass cannot get further.
                Err(error @ (Error::Aborted | Error::Locked(_))) => Err(error),
                Err(error) => {
                    tracing::warn!(%error, "fsck rechecking under the vault lock");
                    self.fsck_pass(verify_data, None)
                }
                checked => checked,
            }
        })
    }

    fn fsck_pass(&self, verify_data: bool, slice: Option<Duration>) -> Result<FsckReport> {
        let access = InnerSlices {
            vault: self,
            slice,
            held: RefCell::new(None),
        };
        let (store, cas, device_id) =
            access.with(|inner| Ok((inner.db.clone(), inner.cas.clone(), inner.device_id)))?;
        let tx = store.read()?;
        crate::core::storage::reference_repair::check(&tx)?;
        crate::core::storage::source_clocks::check_anchored_originals(&tx)?;
        access.with(|inner| {
            super::checkpoint_publication::check(inner, &tx, &self.path, verify_data)
        })?;
        let pending = crate::core::storage::pending::load(&tx, device_id)?;
        let mut report = crate::core::storage::fsck::check(
            &tx,
            &cas,
            verify_data,
            |version| access.with(|inner| verify_version_carrier(inner, &tx, version)),
            |version, source| {
                access.with(|inner| verify_comparison_carrier(inner, &tx, version, source))
            },
        )?;
        report.pending_record_count = u64::from(pending.state.record_count);
        report.staged_reference_count = cas.staged_reference_count()?;
        tx.visit_raw(Table::Segments, &[], None, |key, encoded| access.with(|inner| {
                let bytes = encoded.to_vec();
                let header = segment::verify_signature(&bytes)?;
                let index_key = inner.index_keys.get(&header.epoch).ok_or_else(|| {
                    Error::Corrupted("Stored segment index key is missing".into())
                })?;
                let decoded = inner.decode_index_segment(&bytes, index_key)?;
                let source = crate::core::index::SegmentRef {
                    device: decoded.device,
                    seq: decoded.seq,
                    hash: segment::segment_hash(&bytes),
                };
                if tx
                    .frontier(&decoded.device)?
                    .is_some_and(|entry| entry.applied_seq >= decoded.seq)
                {
                    crate::core::storage::authority_archive::check_mapping(&tx, &bytes, &decoded)?;
                }
                if matches!(decoded.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash) {
                    crate::core::storage::finality::validate_active_records(&tx, &decoded)?;
                } else {
                    decoded.causality.base.verify_bootstrap(&decoded, source.hash, &inner.trust_anchor)?;
                }
                let (past, authority) =
                    crate::core::storage::source_clocks::complete(&tx, &decoded, source.hash)?;
                if crate::core::storage::source_clocks::base_context(&tx, source)?
                    != decoded.causality.base
                    || crate::core::storage::source_clocks::read(&tx, source)? != past
                    || crate::core::storage::source_clocks::authority_context(&tx, source)?
                        != authority
                    || crate::core::storage::source_clocks::verify_signed(&tx, &decoded, source.hash)
                        .is_err()
                {
                    return Err(Error::Corrupted(
                        "Stored complete causal past differs from its authenticated parents".into(),
                    ));
                }
                let identity =
                    crate::core::storage::metadata_store::segment_key(&decoded.device, decoded.seq);
                if key != identity {
                    return Err(Error::Corrupted("Stored segment identity differs".into()));
                }
                let meta = tx
                    .segment_meta(&decoded.device, decoded.seq)?
                    .ok_or_else(|| Error::Corrupted("Stored segment metadata is missing".into()))?;
                if meta.hash != segment::segment_hash(&bytes)
                    || meta.len != bytes.len() as u64
                    || meta.time_ms != decoded.time_ms
                    || meta.prev != decoded.prev
                    || meta.epoch != decoded.epoch
                {
                    return Err(Error::Corrupted(
                        "Stored segment metadata differs from signed bytes".into(),
                    ));
                }
                report.segment_count = report
                    .segment_count
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupted("Integrity segment count overflow".into()))?;
                Ok(())
            }))?;
        let mut proof_tips = BTreeMap::new();
        tx.visit_raw(Table::BootstrapSources, &[], None, |key, encoded| access.with(|inner| {
                let bytes = encoded.to_vec();
                let header = segment::verify_signature(&bytes)?;
                let index_key = inner.index_keys.get(&header.epoch).ok_or_else(|| {
                    Error::Corrupted("Proof source clock key is unavailable".into())
                })?;
                let original = inner.decode_index_segment(&bytes, index_key)?;
                let source = crate::core::index::SegmentRef {
                    device: original.device,
                    seq: original.seq,
                    hash: segment::segment_hash(&bytes),
                };
                crate::core::storage::authority_archive::check_mapping(&tx, &bytes, &original)?;
                if matches!(original.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash) {
                    crate::core::storage::finality::validate_active_records(&tx, &original)?;
                } else {
                    original.causality.base.verify_bootstrap(&original, source.hash, &inner.trust_anchor)?;
                }
                let (past, authority) =
                    crate::core::storage::source_clocks::complete(&tx, &original, source.hash)?;
                if key
                    != crate::core::storage::metadata_store::segment_key(&source.device, source.seq)
                    || crate::core::storage::source_clocks::base_context(&tx, source)?
                        != original.causality.base
                    || crate::core::storage::source_clocks::read(&tx, source)? != past
                    || crate::core::storage::source_clocks::authority_context(&tx, source)?
                        != authority
                {
                    return Err(Error::Corrupted(
                        "Proof source clock differs from its signed complete past".into(),
                    ));
                }
                let parents_present = (original.seq == 1
                    || tx
                        .segment_hash(&original.device, original.seq - 1)?
                        .is_some())
                    && original.causality.listed.iter().all(|dep| {
                        tx.segment_hash(&dep.device, dep.seq)
                            .unwrap_or(None)
                            .is_some()
                    });
                if parents_present
                    && crate::core::storage::source_clocks::verify_signed(&tx, &original, source.hash)
                        .is_err()
                {
                    return Err(Error::Corrupted(
                        "Proof source clock differs from its signed complete past".into(),
                    ));
                }
                let tip = proof_tips.entry(source.device).or_insert(source);
                if source.seq > tip.seq {
                    *tip = source;
                }
                Ok(())
            }))?;
        if crate::core::storage::source_clocks::proof_frontiers(&tx)?
            != proof_tips.into_values().collect::<Vec<_>>()
        {
            return Err(Error::Corrupted(
                "Proof source tip index differs from its original archive".into(),
            ));
        }
        let mut originals = Vec::new();
        tx.visit_raw(Table::AuthoritySegments, &[], None, |key, encoded| access.with(|inner| {
                let bytes = encoded.to_vec();
                let header = segment::verify_signature(&bytes)?;
                let index_key = inner.index_keys.get(&header.epoch).ok_or_else(|| {
                    Error::Corrupted("Permanent permission epoch is unavailable".into())
                })?;
                let source = inner.decode_index_segment(&bytes, index_key)?;
                let position = crate::core::index::SegmentRef {
                    device: source.device,
                    seq: source.seq,
                    hash: segment::segment_hash(&bytes),
                };
                if matches!(source.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash) {
                    crate::core::storage::finality::validate_active_records(&tx, &source)?;
                } else {
                    source.causality.base.verify_bootstrap(&source, position.hash, &inner.trust_anchor)?;
                }
                let (past, authority) =
                    crate::core::storage::source_clocks::complete(&tx, &source, position.hash)?;
                if key
                    != crate::core::storage::metadata_store::segment_key(&source.device, source.seq)
                    || crate::core::storage::source_clocks::base_context(&tx, position)?
                        != source.causality.base
                    || crate::core::storage::source_clocks::read(&tx, position)? != past
                    || crate::core::storage::source_clocks::authority_context(&tx, position)?
                        != authority
                {
                    return Err(Error::Corrupted(
                        "Permanent permission position or context differs".into(),
                    ));
                }
                let parents_present = (source.seq == 1
                    || tx.segment_hash(&source.device, source.seq - 1)?.is_some())
                    && source.causality.listed.iter().all(|dep| {
                        tx.segment_hash(&dep.device, dep.seq)
                            .unwrap_or(None)
                            .is_some()
                    });
                if parents_present
                    && crate::core::storage::source_clocks::verify_signed(&tx, &source, position.hash)
                        .is_err()
                {
                    return Err(Error::Corrupted(
                        "Permanent permission position or context differs".into(),
                    ));
                }
                crate::core::storage::authority_archive::check_mapping(&tx, &bytes, &source)?;
                originals.push(bytes);
                Ok(())
            }))?;
        access.with(|inner| {
            devices::verified_sparse_authority_at(
                &tx,
                &inner.trust_anchor,
                &originals,
                &inner.epoch_keys,
            )
        })?;
        crate::core::storage::authority_archive::visit_mappings(&tx, |reference| {
            let bytes = crate::core::storage::authority_archive::read(&tx, reference)?;
            let header = segment::verify_signature(&bytes)?;
            access.with(|inner| {
                let key = inner.index_keys.get(&header.epoch).ok_or_else(|| {
                    Error::Corrupted("Mapped permission epoch is unavailable".into())
                })?;
                crate::core::storage::authority_archive::validate_source(
                    &inner.decode_index_segment(&bytes, key)?,
                    reference,
                )
            })
        })?;
        crate::core::audit::scope::results(report.version_count);
        Ok(report)
    }
}

/// How long one fsck slice may hold the vault lock before letting other work in.
const FSCK_LOCK_SLICE: Duration = Duration::from_millis(20);
/// The pause after a slice, long enough for a waiting thread to take the lock.
const FSCK_LOCK_PAUSE: Duration = Duration::from_millis(1);

#[cfg(test)]
thread_local! {
    /// Runs each time a sliced fsck has released the vault lock.
    static FSCK_RELEASED: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    /// Replaces the slice length for fsck on this thread.
    static FSCK_SLICE: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

fn fsck_lock_slice() -> Duration {
    #[cfg(test)]
    if let Some(slice) = FSCK_SLICE.with(std::cell::Cell::get) {
        return slice;
    }
    FSCK_LOCK_SLICE
}

/// The vault lock as fsck sees it: held throughout without a slice, otherwise
/// taken again whenever the previous slice ran out.
struct InnerSlices<'v> {
    vault: &'v Vault,
    slice: Option<Duration>,
    held: RefCell<Option<(MutexGuard<'v, VaultInner>, std::time::Instant)>>,
}

impl InnerSlices<'_> {
    fn with<T>(&self, work: impl FnOnce(&VaultInner) -> Result<T>) -> Result<T> {
        let mut held = self.held.borrow_mut();
        if let (Some(slice), Some((_, since))) = (self.slice, held.as_ref())
            && since.elapsed() >= slice
        {
            *held = None;
            #[cfg(test)]
            FSCK_RELEASED.with(|hook| {
                if let Some(hook) = hook.borrow_mut().as_mut() {
                    hook();
                }
            });
            std::thread::sleep(FSCK_LOCK_PAUSE);
        }
        if held.is_none() {
            *held = Some((self.vault.lock_inner()?, std::time::Instant::now()));
        }
        match held.as_ref() {
            Some((inner, _)) => work(inner),
            None => Err(Error::Locked("Vault lock was not taken".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use std::time::Duration;

    #[test]
    fn cancelled_check_aborts_and_releases_the_vault_for_the_next_operation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.write_file("kept", b"kept bytes")?;
        let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        assert!(matches!(
            vault.fsck_cancellable(false, cancelled),
            Err(Error::Aborted)
        ));
        vault.write_file("after", b"written after cancellation")?;
        assert_eq!(vault.read_file("kept")?, b"kept bytes");
        let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        assert_eq!(vault.fsck_cancellable(false, running)?.version_count, 2);
        Ok(())
    }

    #[test]
    fn sliced_check_lets_other_vault_work_run_between_slices() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        for index in 0..8 {
            vault.write_file(&format!("file-{index}"), b"bytes")?;
            vault.flush_pending_records()?;
        }
        let before = vault.fsck(false)?.version_count;
        let (released_tx, released_rx) = std::sync::mpsc::channel();
        let (written_tx, written_rx) = std::sync::mpsc::channel::<()>();
        let report = std::thread::scope(|scope| -> Result<FsckReport> {
            let check = scope.spawn(|| {
                super::FSCK_SLICE.with(|slice| slice.set(Some(Duration::ZERO)));
                let mut first = true;
                super::FSCK_RELEASED.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        if std::mem::take(&mut first) {
                            let _ = released_tx.send(());
                            // The write below needs the vault lock this slice released.
                            let _ = written_rx.recv_timeout(Duration::from_secs(30));
                        }
                    }));
                });
                vault.fsck_pass(false, Some(Duration::ZERO))
            });
            released_rx
                .recv_timeout(Duration::from_secs(30))
                .map_err(|_| Error::Other("fsck never released the vault lock".into()))?;
            vault.write_file("during", b"written while fsck runs")?;
            let _ = written_tx.send(());
            check
                .join()
                .map_err(|_| Error::Other("fsck thread panicked".into()))?
        })?;
        // The check reads the snapshot taken before the concurrent write.
        assert_eq!(report.version_count, before);
        assert_eq!(vault.read_file("during")?, b"written while fsck runs");
        assert!(vault.fsck(false)?.version_count > before);
        Ok(())
    }

    #[test]
    fn signed_record_ordinal_orders_same_segment_heads_before_their_clocks() -> Result<()> {
        let root = tempfile::tempdir()?;
        let a = Vault::create(root.path().join("a"), "pw")?;
        a.write_file("key", b"shared base")?;
        a.flush_pending_records()?;
        let enroll = |name: &str| -> Result<Vault> {
            let pending = PendingDevice::new(name)?;
            let bundle = a.enroll_device(&pending.request()?)?;
            pending.complete(
                root.path().join(name),
                "pw",
                &bundle,
                crate::core::LogicalArtifactLimits::default(),
            )
        };
        let b = enroll("b")?;
        let c_path = root.path().join("c");
        let c = enroll("c")?;
        for peer in [&b, &c] {
            for (_, bytes) in a.export_segments_since(&[])? {
                peer.import_segment(&bytes)?;
            }
        }
        a.write_file("key", b"earlier ordinal with a larger clock")?;
        b.write_file("key", b"later ordinal with a smaller clock")?;
        a.flush_pending_records()?;
        b.flush_pending_records()?;
        let first = a.head("key")?.version;
        let expected = b.head("key")?.version;
        let carrying = |vault: &Vault, id| -> Result<segment::Segment> {
            for (name, bytes) in vault.export_segments_since(&[])? {
                let source = vault
                    .inspect_checkpoint_source_envelope(name, &bytes)?
                    .ok_or_else(|| Error::Corrupted("Test source key missing".into()))?;
                if source.records.iter().any(
                    |record| matches!(record, IndexRecord::Version(version) if version.id == id),
                ) {
                    return Ok(source);
                }
            }
            Err(Error::Corrupted("Test source missing".into()))
        };
        let mut original = carrying(&a, first)?;
        let other = carrying(&b, expected)?;
        let ordinal = other
            .records
            .iter()
            .position(
                |record| matches!(record, IndexRecord::Version(version) if version.id == expected),
            )
            .ok_or_else(|| Error::Corrupted("Test record missing".into()))?;
        assert_eq!(original.records.len(), 1);
        original.records.push(other.records[ordinal].clone());
        original
            .record_bodies
            .push(other.record_bodies[ordinal].clone());
        original.record_commits = vec![
            crate::core::index::RecordCommit {
                commit_time_ms: 300,
            },
            crate::core::index::RecordCommit {
                commit_time_ms: 200,
            },
        ];
        let wire = {
            let inner = a.lock_inner()?;
            let key = inner
                .index_keys
                .get(&original.epoch)
                .ok_or_else(|| Error::Corrupted("Test index key missing".into()))?;
            segment::encode(&original, &**key, inner.device()?)?
        };
        assert_eq!(
            c.import_segment(&wire)?,
            crate::core::ImportOutcome::Imported
        );
        assert_eq!(c.head("key")?.version, expected);
        c.set_role(Role::Partial)?;
        assert_eq!(c.head("key")?.version, expected);
        c.fsck(false)?;
        c.close()?;
        let c = Vault::open(c_path, "pw")?;
        assert_eq!(c.head("key")?.version, expected);
        assert_eq!(
            c.file_history("key")?
                .iter()
                .filter(|version| version.is_head)
                .count(),
            2
        );
        Ok(())
    }

    #[test]
    fn merged_signed_records_keep_commit_times_through_import_reopen_and_fsck() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = Vault::create(root.path().join("source"), "password")?;
        let pending = PendingDevice::new("record-commit-reader")?;
        let bundle = source.enroll_device(&pending.request()?)?;
        let path = root.path().join("reader");
        let reader = pending.complete(
            &path,
            "password",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        for (_, bytes) in source.export_segments_since(&[])? {
            reader.import_segment(&bytes)?;
        }
        let frontier = reader
            .local_frontier()?
            .into_iter()
            .map(|r| (r.device, r.seq))
            .collect::<Vec<_>>();
        source.write_file("first", b"first committed body")?;
        source.flush_pending_records()?;
        source.write_file("second", b"second committed body")?;
        source.flush_pending_records()?;
        let wire = {
            let originals = source.export_segments_since(&frontier)?;
            assert_eq!(originals.len(), 2);
            let inner = source.lock_inner()?;
            let index_key = inner
                .index_keys
                .get(&inner.current_epoch)
                .ok_or_else(|| Error::Corrupted("Missing test index key".into()))?;
            let mut merged = inner.decode_index_segment(&originals[0].1, &**index_key)?;
            let second = inner.decode_index_segment(&originals[1].1, &**index_key)?;
            merged.records.extend(second.records);
            merged.record_bodies.extend(second.record_bodies);
            merged.record_commits = vec![
                crate::core::index::RecordCommit {
                    commit_time_ms: 100,
                },
                crate::core::index::RecordCommit {
                    commit_time_ms: 250,
                },
            ];
            merged.time_ms = 9000;
            segment::encode(&merged, &**index_key, inner.device()?)?
        };
        reader.import_segment(&wire)?;
        assert_eq!(reader.file_history("first")?[0].time_ms, 100);
        assert_eq!(reader.file_history("second")?[0].time_ms, 250);
        reader.set_content_source(source.cached_ciphertext_source()?)?;
        reader.fetch_missing_content()?;
        assert_eq!(reader.read_file("first")?, b"first committed body");
        assert_eq!(reader.read_file("second")?, b"second committed body");
        reader.fsck(true)?;
        reader.close()?;
        let reader = Vault::open(&path, "password")?;
        assert_eq!(reader.file_history("first")?[0].time_ms, 100);
        assert_eq!(reader.file_history("second")?[0].time_ms, 250);
        reader.fsck(true)?;
        Ok(())
    }

    #[test]
    fn fsck_counts_concurrent_path_kinds_and_shared_parent_local_children() -> Result<()> {
        let root = tempfile::tempdir()?;
        let owner = Vault::create(root.path().join("owner"), "password")?;
        let pending = PendingDevice::new("namespace-peer")?;
        let bundle = owner.enroll_device(&pending.request()?)?;
        let peer = pending.complete(
            root.path().join("peer"),
            "password",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        owner.create_directory("tree")?;
        peer.create_directory("tree")?;
        owner.write_file("tree/item", b"file contender")?;
        peer.create_directory("tree/item")?;
        let frontier = peer
            .local_frontier()?
            .into_iter()
            .map(|entry| (entry.device, entry.seq))
            .collect::<Vec<_>>();
        for (_, bytes) in owner.export_segments_since(&frontier)? {
            peer.import_segment(&bytes)?;
        }
        let frontier = owner
            .local_frontier()?
            .into_iter()
            .map(|entry| (entry.device, entry.seq))
            .collect::<Vec<_>>();
        for (_, bytes) in peer.export_segments_since(&frontier)? {
            owner.import_segment(&bytes)?;
        }
        for vault in [&owner, &peer] {
            let report = vault.fsck(false)?;
            assert_eq!(report.namespace_entry_count, 4);
            assert_eq!(report.directory_count, 2);
        }
        owner.set_local_only_patterns(&["*.tmp".into()])?;
        owner.write_file("tree/local.tmp", b"local child below shared ancestors")?;
        let report = owner.fsck(true)?;
        assert_eq!(report.local_entry_count, 1);
        assert_eq!(
            owner.read_file("tree/local.tmp")?,
            b"local child below shared ancestors"
        );
        Ok(())
    }

    #[test]
    fn fsck_checks_directory_counts_and_preserves_namespace_bytes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.write_file("projects/docs/readme", b"checked namespace")?;
        vault.create_directory("empty")?;
        vault.set_local_only_patterns(&["private".into(), "private/**".into()])?;
        vault.create_directory("private")?;
        vault.write_file("private/note", b"local namespace")?;
        let report = vault.fsck(true)?;
        assert_eq!(report.namespace_entry_count, 2);
        assert_eq!(report.directory_count, 3);
        assert_eq!(report.local_entry_count, 2);
        let (key, original) = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            let (key, sealed) = tx
                .range_raw(Table::Dirs, &[], None, 1)?
                .into_iter()
                .next()
                .ok_or_else(|| Error::Corrupted("Missing directory check fixture".into()))?;
            let original: crate::core::storage::metadata_store::ChildEntry =
                tx.open_sealed(Table::Dirs, &key, &sealed)?;
            let mut incorrect = original.clone();
            incorrect.below += 1;
            tx.put_sealed(Table::Dirs, &key, &incorrect)?;
            tx.commit()?;
            (key, original)
        };
        assert!(
            vault.fsck(false).is_err(),
            "Directory counts must be checked against live namespace paths"
        );
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.put_sealed(Table::Dirs, &key, &original)?;
            tx.commit()?;
        }
        let before = crate::core::storage::metadata_store::unchanged_file_evidence(
            &root.path().join("metadata.redb"),
        )?;
        vault.fsck(true)?;
        assert_eq!(
            before,
            crate::core::storage::metadata_store::unchanged_file_evidence(
                &root.path().join("metadata.redb")
            )?
        );
        vault.rename_directory("projects", "archive", false)?;
        vault.fsck(true)?;
        assert_eq!(
            vault.read_file("archive/docs/readme")?,
            b"checked namespace"
        );
        assert_eq!(vault.read_file("private/note")?, b"local namespace");
        Ok(())
    }

    #[test]
    fn fsck_streams_live_and_historical_occurrences_without_rewriting_the_vault() -> Result<()> {
        #[cfg(feature = "work-metrics")]
        {
            let name = "core::vault::fsck::tests::fsck_streams_live_and_historical_occurrences_without_rewriting_the_vault";
            if std::env::var("CIPHERFS_FSCK_CHILD").as_deref() != Ok(name) {
                let output = std::process::Command::new(std::env::current_exe()?)
                    .args(["--exact", name, "--nocapture", "--test-threads=1"])
                    .env("CIPHERFS_FSCK_CHILD", name)
                    .output()?;
                println!("{}", String::from_utf8_lossy(&output.stdout));
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                return Ok(());
            }
        }
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.write_file("first", b"shared ciphertext")?;
        vault.flush_pending_records()?;
        vault.write_file("second", b"shared ciphertext")?;
        vault.flush_pending_records()?;
        vault.write_file("first", b"replacement ciphertext")?;
        vault.flush_pending_records()?;
        #[cfg(feature = "work-metrics")]
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let report = vault.fsck(true)?;
        #[cfg(feature = "work-metrics")]
        {
            let work = measurement.finish();
            assert_eq!(work.metadata_write_transaction_count, 0);
            assert_eq!(work.cas_write_transaction_count, 0);
            assert_eq!(work.pack_fsync_count, 0);
        }
        assert_eq!(report.version_count, 3);
        assert_eq!(report.shared_occurrence_count, 3);
        assert_eq!(report.local_occurrence_count, 0);
        assert_eq!(report.missing_unit_count, 0);
        assert!(report.verified_ciphertext_bytes > 0);
        assert!(report.segment_count >= 4);
        assert_eq!(vault.read_file("first")?, b"replacement ciphertext");
        vault.close()?;
        let vault = Vault::open(root.path(), "password")?;
        assert_eq!(vault.fsck(true)?.shared_occurrence_count, 3);
        Ok(())
    }

    #[test]
    fn fsck_reports_missing_partial_content_without_fetching_or_changing_ownership() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.write_file("partial", b"partial content")?;
        let (hash, count) = {
            let mut inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let file = live_file(&tx, "partial")?.ok_or_else(|| Error::not_found("partial"))?;
            let hash = file.body()?.units[0].id;
            let count = inner.cas.get_ref_count(&hash)?;
            drop(tx);
            inner.remove_staging_pack_for_test(&hash)?;
            inner.cas.take_cached_chunk_for_test(&hash)?;
            (hash, count)
        };
        let report = vault.fsck(true)?;
        assert_eq!(report.missing_unit_count, 1);
        assert_eq!(report.shared_occurrence_count, 1);
        assert_eq!(vault.lock_inner()?.cas.get_ref_count(&hash)?, count);
        Ok(())
    }
}
