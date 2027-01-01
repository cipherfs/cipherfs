//! Continuous holder claims must stop at a missing earlier content unit.

use super::*;
use crate::core::index::ImportOutcome;
use crate::core::storage::CiphertextSource;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn return_journal_survives_reopen_and_protects_bodies() -> Result<()> {
    use crate::core::wire::metadata_generated::LocalReturnJournalEntry;
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "pw")?;
    vault.set_role(Role::Partial)?;
    vault.write_file("journaled", b"retain this body")?;
    let key = [1u64.to_be_bytes().as_slice(), 0u32.to_be_bytes().as_slice()].concat();
    let row = {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        let pending = crate::core::storage::pending::load(&tx, inner.device_id)?;
        let body = pending
            .bodies
            .last()
            .ok_or_else(|| Error::Corrupted("Missing pending body".into()))?;
        let commit = pending
            .commits
            .last()
            .ok_or_else(|| Error::Corrupted("Missing pending commit".into()))?;
        let IndexRecord::Version(version) = pending.records.last().unwrap() else {
            return Err(Error::Corrupted("Missing pending version".into()));
        };
        assert!(crate::core::storage::retirement_work::may_release_body(
            &tx,
            inner.device_id,
            &version.id,
            u64::MAX,
            0
        )?);
        let row = LocalReturnJournalEntry {
            original_record: body.body().to_vec(),
            committed_epoch_ms: commit.commit_time_ms,
            replayed_version: Vec::new(),
            phase: 0,
            expired: false,
            displaced_version: Vec::new(),
        };
        tx.put_sealed(Table::ReturnJournal, &key, &row)?;
        assert!(!crate::core::storage::retirement_work::may_release_body(
            &tx,
            inner.device_id,
            &version.id,
            u64::MAX,
            0
        )?);
        tx.commit()?;
        row
    };
    let mut policy = vault.local_content_policy()?;
    policy.read_cache_max_bytes = 0;
    vault.set_local_content_policy(&policy)?;
    vault.maintain_retirements()?;
    assert_eq!(vault.evict_read_cache()?.evicted_units, 0);
    assert_eq!(vault.read_file("journaled")?, b"retain this body");
    vault.close()?;
    let reopened = Vault::open(&path, "pw")?;
    {
        let inner = reopened.lock_inner()?;
        let tx = inner.db.read()?;
        assert_eq!(
            tx.get_sealed::<LocalReturnJournalEntry>(Table::ReturnJournal, &key)?,
            Some(row)
        );
    }
    reopened.maintain_retirements()?;
    assert_eq!(reopened.evict_read_cache()?.evicted_units, 0);
    assert_eq!(reopened.read_file("journaled")?, b"retain this body");
    Ok(())
}

struct GatedSource {
    source: Arc<dyn CiphertextSource>,
    blocked: [u8; 32],
    available: AtomicBool,
    requests: Mutex<Vec<[u8; 32]>>,
}

impl GatedSource {
    fn take_requests(&self) -> Result<Vec<[u8; 32]>> {
        let mut requests = self
            .requests
            .lock()
            .map_err(|_| Error::Locked("Cannot inspect fixture requests".into()))?;
        Ok(std::mem::take(&mut *requests))
    }
}

impl CiphertextSource for GatedSource {
    fn fetch_ciphertext(&self, hash_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        let hash = crate::core::helpers::try_bytes_into(hash_bytes)?;
        self.requests
            .lock()
            .map_err(|_| Error::Locked("Cannot record fixture request".into()))?
            .push(hash);
        if hash == self.blocked && !self.available.load(Ordering::SeqCst) {
            return Ok(None);
        }
        self.source.fetch_ciphertext(hash_bytes)
    }
}

fn import_all(from: &Vault, to: &Vault) -> Result<()> {
    let known = to
        .local_frontier()?
        .into_iter()
        .map(|p| (p.device, p.seq))
        .collect::<Vec<_>>();
    let mut remaining = from.export_segments_since(&known)?;
    for _ in 0..16 {
        let mut deferred = Vec::new();
        for (name, bytes) in remaining {
            match to.import_segment(&bytes)? {
                ImportOutcome::Imported | ImportOutcome::Duplicate => {}
                ImportOutcome::Deferred { .. } => deferred.push((name, bytes)),
                ImportOutcome::Rejected(reason) => return Err(Error::Corrupted(reason)),
                ImportOutcome::Ignored | ImportOutcome::Held => {
                    return Err(Error::Corrupted("Unexpected ignored segment".into()));
                }
            }
        }
        if deferred.is_empty() {
            return Ok(());
        }
        remaining = deferred;
    }
    Err(Error::Corrupted(
        "Fixture source replay did not converge".into(),
    ))
}

fn own_seq(vault: &Vault) -> Result<u64> {
    let own = vault.device_id()?;
    vault
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == own)
        .map(|p| p.seq)
        .ok_or_else(|| Error::Corrupted("Missing fixture source frontier".into()))
}

fn mark(vault: &Vault, author: DeviceId) -> Result<u64> {
    let inner = vault.lock_inner()?;
    let tx = inner.db.read()?;
    tx.last_version_seq(
        &author,
        content_marks(&tx)?.get(&author).copied().unwrap_or(0),
    )
}

fn missing(vault: &Vault) -> Result<u64> {
    let inner = vault.lock_inner()?;
    crate::core::storage::missing_units::count_missing(&inner.db.read()?)
}

fn single_unit(vault: &Vault, path: &str) -> Result<[u8; 32]> {
    let units = vault.content_units(path)?;
    match units.as_slice() {
        [unit] => Ok(*unit),
        _ => Err(Error::Corrupted(
            "Fixture must have one content unit".into(),
        )),
    }
}

fn assert_remote_holder(
    observer: &Vault,
    reader: DeviceId,
    versions: &[VersionId],
    expected: bool,
) -> Result<()> {
    for version in versions {
        assert_eq!(
            observer
                .version_availability(version)?
                .contains(&Holder::Device(reader)),
            expected,
            "Published continuous holder claim for {version}"
        );
    }
    Ok(())
}

#[test]
fn content_hole_never_confirms_later_prefix() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let mut options = source.write_options()?;
    options.publisher.publish_window_ms = 60_000;
    source.set_write_options(options)?;
    let pending = PendingDevice::new("content-hole-reader")?.with_role(Role::Full);
    let enrollment = source.enroll_device(&pending.request()?)?;
    let reader_path = root.path().join("reader");
    let reader = pending.complete(&reader_path, "pw", &enrollment, Default::default())?;
    let author = source.device_id()?;
    let reader_id = reader.device_id()?;

    // A complete sibling in the same carrier cannot hide the first missing unit.
    source.write_file("blocked", b"early missing ciphertext")?;
    source.write_file("sibling", b"same carrier available ciphertext")?;
    assert_eq!(source.pending_record_count()?, 2);
    source.flush_pending_records()?;
    let hole_seq = own_seq(&source)?;
    source.write_file("later", b"later carrier available ciphertext")?;
    source.flush_pending_records()?;
    let complete_seq = own_seq(&source)?;
    assert_eq!(complete_seq, hole_seq + 1);
    let versions = [
        source.head("blocked")?.version,
        source.head("sibling")?.version,
        source.head("later")?.version,
    ];
    let blocked = single_unit(&source, "blocked")?;
    let sibling = single_unit(&source, "sibling")?;
    let later = single_unit(&source, "later")?;
    // Permit later eviction by advertising the source's retained complete copy.
    while source.flush_remote_pack(true)?.is_some() {}
    source.publish_sync_position()?;
    source.flush_pending_records()?;
    let gate = Arc::new(GatedSource {
        source: source.cached_ciphertext_source()?,
        blocked,
        available: AtomicBool::new(false),
        requests: Mutex::new(Vec::new()),
    });
    reader.set_content_source(gate.clone())?;
    import_all(&source, &reader)?;
    assert_eq!(missing(&reader)?, 3);
    let report = reader.fetch_missing_content()?;
    assert_eq!(report.queued_versions, 3);
    assert_eq!(report.fetched_units, 2);
    assert_eq!(report.missing_units, 1);
    let requests = gate.take_requests()?;
    for unit in [blocked, sibling, later] {
        assert!(requests.contains(&unit));
    }
    assert!(!reader.is_content_cached("blocked")?);
    assert!(reader.is_content_cached("sibling")?);
    assert!(reader.is_content_cached("later")?);
    assert!(mark(&reader, author)? < hole_seq);
    assert_eq!(missing(&reader)?, 1);
    reader.publish_sync_position()?;
    import_all(&reader, &source)?;
    assert_remote_holder(&source, reader_id, &versions, false)?;

    // Missing state, cached later bodies and the continuous frontier survive reopen.
    reader.close()?;
    let reader = Vault::open(&reader_path, "pw")?;
    reader.set_content_source(gate.clone())?;
    assert!(mark(&reader, author)? < hole_seq);
    assert_eq!(missing(&reader)?, 1);
    assert_eq!(
        reader.read_file("later")?,
        b"later carrier available ciphertext"
    );
    assert_eq!(
        reader.read_file("sibling")?,
        b"same carrier available ciphertext"
    );
    assert!(gate.take_requests()?.is_empty());
    gate.available.store(true, Ordering::SeqCst);
    let report = reader.fetch_missing_content()?;
    assert_eq!(report.queued_versions, 1);
    assert_eq!(report.fetched_units, 1);
    assert!(report.is_complete());
    let requests = gate.take_requests()?;
    assert!(!requests.is_empty());
    assert!(requests.iter().all(|hash| *hash == blocked));
    assert_eq!(missing(&reader)?, 0);
    assert_eq!(mark(&reader, author)?, complete_seq);
    reader.publish_sync_position()?;
    import_all(&reader, &source)?;
    assert_remote_holder(&source, reader_id, &versions, true)?;
    reader.fsck(true)?;

    // The Full role is withdrawn while the confirmed volume bytes remain.
    reader.set_role(Role::Partial)?;
    let mut policy = reader.local_content_policy()?;
    policy.read_cache_max_bytes = 0;
    reader.set_local_content_policy(&policy)?;
    assert_eq!(reader.evict_read_cache()?.evicted_units, 0);
    assert_eq!(missing(&reader)?, 0);
    import_all(&reader, &source)?;
    assert_remote_holder(&source, reader_id, &versions, false)?;
    // The existing replicas meet the Full frontier immediately on promotion.
    reader.set_role(Role::Full)?;
    import_all(&reader, &source)?;
    assert_remote_holder(&source, reader_id, &versions, true)?;
    let report = reader.fetch_missing_content()?;
    assert_eq!(report.fetched_units, 0);
    assert!(report.is_complete());
    assert_eq!(missing(&reader)?, 0);
    assert_eq!(mark(&reader, author)?, complete_seq);
    reader.publish_sync_position()?;
    import_all(&reader, &source)?;
    assert_remote_holder(&source, reader_id, &versions, true)?;
    reader.fsck(true)?;
    Ok(())
}

#[test]
fn store_delivery_frontier_requires_atomic_batch_tail_and_cross_author_past() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("source");
    let source = Vault::create(&path, "pw")?;
    let pending = PendingDevice::new("delivery-dependent-writer")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        root.path().join("peer"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    peer.write_file("dependency", b"cross-author authenticated causal past")?;
    import_all(&peer, &source)?;
    let peer_id = peer.device_id()?;
    let peer_tip = peer
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == peer_id)
        .ok_or_else(|| Error::Corrupted("Missing dependency tip".into()))?;
    let own = source.device_id()?;
    let before = own_seq(&source)?;
    let position = {
        let inner = source.lock_inner()?;
        current_position(&inner.db.read()?)?
    };
    {
        let mut inner = source.lock_inner()?;
        let records = vec![IndexRecord::SyncPosition(position); 513];
        let time = inner.clock.now_ms();
        inner.write_options.publisher.segment_target_bytes =
            crate::core::vault::test_record_payload_bytes(&records[..512], own, time)?;
        inner.commit_with_time(records, Some(time))?;
    }
    assert_eq!(own_seq(&source)?, before + 2);
    let first = {
        let inner = source.lock_inner()?;
        let tx = inner.db.read()?;
        crate::core::index::SegmentRef {
            device: own,
            seq: before + 1,
            hash: tx
                .segment_hash(&own, before + 1)?
                .ok_or_else(|| Error::Corrupted("Missing first batch source".into()))?,
        }
    };
    let last = source
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == own)
        .ok_or_else(|| Error::Corrupted("Missing batch tail".into()))?;
    let expected = BTreeSet::from([peer_tip, last]);
    for reference in [first, last] {
        assert_eq!(
            source
                .segment_delivery_frontier(reference)?
                .into_iter()
                .collect::<BTreeSet<_>>(),
            expected
        );
    }
    let complete_cut = expected
        .iter()
        .map(|point| (point.device, point.seq))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        source.confirmed_delivery_frontier(&complete_cut)?,
        complete_cut
    );
    let mut no_tail = complete_cut.clone();
    no_tail.insert(own, first.seq);
    assert!(
        source
            .confirmed_delivery_frontier(&no_tail)?
            .get(&own)
            .copied()
            .unwrap_or(0)
            < first.seq
    );
    let mut no_past = complete_cut.clone();
    no_past.remove(&peer_id);
    assert!(
        source
            .confirmed_delivery_frontier(&no_past)?
            .get(&own)
            .copied()
            .unwrap_or(0)
            < first.seq
    );
    let mut wrong = first;
    wrong.hash[0] ^= 1;
    assert!(matches!(
        source.segment_delivery_frontier(wrong),
        Err(Error::Corrupted(_))
    ));
    source.close()?;
    let source = Vault::open(&path, "pw")?;
    assert_eq!(
        source
            .segment_delivery_frontier(first)?
            .into_iter()
            .collect::<BTreeSet<_>>(),
        expected
    );
    source.fsck(true)?;
    Ok(())
}

#[test]
fn last_position_in_one_pending_segment_confirms_content() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = PendingDevice::new("batched-position-reader")?.with_role(Role::Full);
    let enrollment = source.enroll_device(&pending.request()?)?;
    let reader_path = root.path().join("reader");
    let reader = pending.complete(&reader_path, "pw", &enrollment, Default::default())?;
    let reader_id = reader.device_id()?;
    let mut options = reader.write_options()?;
    options.publisher.publish_window_ms = 60_000;
    reader.set_write_options(options)?;
    source.write_file("body", b"body fetched after the first position")?;
    while source.flush_remote_pack(true)?.is_some() {}
    import_all(&source, &reader)?;
    assert!(!reader.is_content_cached("body")?);
    let before = reader
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == reader_id)
        .map_or(0, |p| p.seq);
    assert!(reader.publish_sync_position()?);
    reader.set_content_source(source.cached_ciphertext_source()?)?;
    reader.fetch_missing_content()?;
    assert!(reader.is_content_cached("body")?);
    assert!(reader.publish_sync_position()?);
    assert_eq!(reader.pending_record_count()?, 2);
    reader.flush_pending_records()?;
    assert_eq!(own_seq(&reader)?, before + 1);
    import_all(&reader, &source)?;
    let remote = source
        .list_devices()?
        .into_iter()
        .find(|d| d.device == reader_id)
        .ok_or_else(|| Error::Corrupted("Missing reader".into()))?;
    assert!(remote.last_sync_ms.is_some());
    assert!(!remote.catching_up);
    assert_remote_holder(&source, reader_id, &[source.head("body")?.version], true)?;
    reader.close()?;
    let reader = Vault::open(&reader_path, "pw")?;
    let inner = reader.lock_inner()?;
    let tx = inner.db.read()?;
    let (seq, position) = tx
        .sync_position(&reader_id)?
        .ok_or_else(|| Error::Corrupted("Missing persisted position".into()))?;
    let expanded = expand_position(&tx, reader_id, seq, &position)?;
    assert_eq!(as_vec(expanded.content), remote.content_frontier);
    Ok(())
}

#[test]
fn genesis_base_expansion_and_hot_cold_anti_ping_pong_folding() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let source_id = source.device_id()?;
    let pending = PendingDevice::new("peer")?.with_role(Role::Full);
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        root.path().join("peer"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    let peer_id = peer.device_id()?;

    // Before any anchor is admitted, base_anchor == genesis_hash maps
    // exclusively to { genesis_device: 1 } (FORMAT.md §7.6).
    {
        let inner = source.lock_inner()?;
        let tx = inner.db.read()?;
        let genesis_hash = tx.identity()?.trust_anchor.genesis_hash;
        let base = base_map_for_source_base(
            &tx,
            crate::core::index::SourceBase::Anchor(genesis_hash),
            None,
        )?;
        assert_eq!(base, BTreeMap::from([(source_id, 1)]));
        assert_eq!(current_base_map(&tx)?, base);
        let rest = crate::core::index::PositionList {
            rest_at_base: true,
            entries: Vec::new(),
        };
        assert_eq!(rest.expand(&base), BTreeMap::from([(source_id, 1)]));
        let zero = crate::core::index::PositionList {
            rest_at_base: false,
            entries: Vec::new(),
        };
        assert!(zero.expand(&base).is_empty());
    }

    // Write a version at seq 3 (seq 1 = genesis, seq 2 = enroll peer), then
    // append a non-version segment (SyncPosition) at seq 4.
    source.write_file("doc", b"version payload")?;
    source.flush_pending_records()?;
    let version_seq = own_seq(&source)?;
    assert!(source.publish_sync_position()?);
    source.flush_pending_records()?;
    let non_version_seq = own_seq(&source)?;
    assert!(non_version_seq > version_seq);

    // Hot vs. cold folding equivalence against an anchor cut at non_version_seq:
    // - held_seq >= base_cut[a] with no version in (base_cut[a], held_seq] folds
    //   directly to base_cut[a], producing 0 entries under rest_at_base = true.
    // - held_seq < base_cut[a] folds to last version-bearing seq in [1, held_seq].
    let simulated_base = BTreeMap::from([(source_id, non_version_seq), (peer_id, 2)]);
    let hot_folded = {
        let inner = source.lock_inner()?;
        let tx = inner.db.read()?;
        let held = BTreeMap::from([(source_id, non_version_seq + 3), (peer_id, 2)]);
        let folded = fold_against_base(&tx, held, &simulated_base)?;
        assert_eq!(folded, simulated_base);
        let encoded = crate::core::index::PositionList::encode_shortest(&folded, &simulated_base);
        assert!(encoded.rest_at_base);
        assert!(encoded.entries.is_empty());
        // Below base_cut: folds to last version-bearing segment in [1, held_seq].
        let behind = fold_against_base(
            &tx,
            BTreeMap::from([(source_id, version_seq)]),
            &simulated_base,
        )?;
        assert_eq!(behind, BTreeMap::from([(source_id, version_seq)]));
        let before_any_version = fold_against_base(
            &tx,
            BTreeMap::from([(source_id, version_seq - 1)]),
            &simulated_base,
        )?;
        assert!(before_any_version.is_empty());
        folded
    };

    // Simulate a cold device whose pre-base SegVersions for `source_id` were
    // compacted out: folding held >= base_cut produces the exact same bytes.
    {
        let inner = peer.lock_inner()?;
        let tx = inner.db.read()?;
        assert_eq!(tx.last_version_seq(&source_id, non_version_seq)?, 0);
        let cold_folded = fold_against_base(
            &tx,
            BTreeMap::from([(source_id, non_version_seq + 3), (peer_id, 2)]),
            &simulated_base,
        )?;
        assert_eq!(cold_folded, hot_folded);
    }

    // Calling publish_sync_position again with no new versions does not republish.
    assert!(!source.publish_sync_position()?);
    Ok(())
}
