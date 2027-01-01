//! Chapter-one contracts over real receipts, signed sources and independent replay.
use super::*;
use crate::core::index::{ImportOutcome, RetentionPolicy, Segment};
use std::sync::atomic::{AtomicU64, Ordering};

const BASE_EPOCH_MS: u64 = 1_800_000_000_000;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(BASE_EPOCH_MS)))
    }
    fn set(&self, offset_ms: u64) {
        self.0.store(BASE_EPOCH_MS + offset_ms, Ordering::SeqCst);
    }
}

fn deferred(vault: &Vault) -> Result<()> {
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 60_000;
    vault.set_write_options(options)
}

fn enroll(source: &Vault, path: &std::path::Path, clock: Arc<TestClock>) -> Result<Vault> {
    let pending = PendingDevice::new("contract reader")?.with_role(Role::Partial);
    let bundle = source.enroll_device(&pending.request()?)?;
    let peer = pending.complete(path, "pw", &bundle, Default::default())?;
    peer.set_clock(clock)?;
    deferred(&peer)?;
    peer.add_content_source(source.cached_ciphertext_source()?)?;
    Ok(peer)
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
        "Contract source replay did not converge".into(),
    ))
}

fn decode(vault: &Vault, bytes: &[u8]) -> Result<Segment> {
    let inner = vault.lock_inner()?;
    let header = segment::peek_header(bytes)?;
    inner.decode_index_segment(
        bytes,
        inner
            .index_keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Missing contract key".into()))?,
    )
}

fn latest(vault: &Vault) -> Result<Segment> {
    let own = vault.device_id()?;
    let tip = vault
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == own)
        .ok_or_else(|| Error::Corrupted("Missing contract frontier".into()))?;
    let (_, bytes) = vault
        .segment(&own, tip.seq)?
        .ok_or_else(|| Error::Corrupted("Missing contract source".into()))?;
    decode(vault, &bytes)
}

fn acknowledge(vault: &Vault) -> Result<()> {
    vault.flush_pending_records()?;
    vault.mark_published(latest(vault)?.seq)
}

fn heads(vault: &Vault, path: &str) -> Result<Vec<VersionId>> {
    let inner = vault.lock_inner()?;
    let tx = inner.db.read()?;
    Ok(live_file(&tx, path)?
        .ok_or_else(|| Error::not_found(path))?
        .state
        .heads)
}

#[test]
fn log_derived_state_rebuild_matches() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let source = Vault::create_with_clock(root.path().join("source"), "pw", clock.clone())?;
    deferred(&source)?;
    let peer = enroll(&source, &root.path().join("peer"), clock.clone())?;
    source.add_content_source(peer.cached_ciphertext_source()?)?;
    let cold_path = root.path().join("cold");
    let cold = enroll(&source, &cold_path, clock.clone())?;
    import_all(&source, &peer)?;
    source.write_file("race", b"shared base")?;
    source.write_file("deleted", b"retained history")?;
    import_all(&source, &peer)?;
    clock.set(10);
    source.write_file("race", b"first concurrent body")?;
    clock.set(20);
    peer.write_file("race", b"second concurrent body")?;
    import_all(&source, &peer)?;
    import_all(&peer, &source)?;
    clock.set(30);
    source.delete_file("deleted")?;
    source.create_directory("empty")?;
    source.create_directory("empty/nested")?;
    import_all(&source, &peer)?;
    let entries = source.list_file_entries("")?;
    let selected = source.head("race")?.version;
    let original_heads = heads(&source, "race")?;
    assert_eq!(original_heads.len(), 2);
    assert_eq!(source.read_file("race")?, b"second concurrent body");
    let history = source
        .file_history("race")?
        .into_iter()
        .map(|v| v.version)
        .collect::<Vec<_>>();
    source.lock_inner()?.refresh_authority(true)?;
    assert_eq!(source.list_file_entries("")?, entries);
    assert_eq!(source.head("race")?.version, selected);
    assert_eq!(heads(&source, "race")?, original_heads);
    assert_eq!(
        source
            .file_history("race")?
            .into_iter()
            .map(|v| v.version)
            .collect::<Vec<_>>(),
        history
    );
    clock.set(50_000);
    import_all(&source, &cold)?;
    cold.add_content_source(peer.cached_ciphertext_source()?)?;
    assert_eq!(cold.local_frontier()?, source.local_frontier()?);
    assert_eq!(cold.list_file_entries("")?, entries);
    assert_eq!(cold.head("race")?.version, selected);
    assert_eq!(heads(&cold, "race")?, original_heads);
    assert_eq!(
        cold.file_history("race")?
            .into_iter()
            .map(|v| v.version)
            .collect::<Vec<_>>(),
        history
    );
    assert_eq!(cold.read_file("race")?, b"second concurrent body");
    assert!(!cold.exists("deleted")?);
    assert_eq!(
        cold.get_entry_info("empty/nested")?,
        source.get_entry_info("empty/nested")?
    );
    source.fsck(true)?;
    cold.fsck(true)?;
    cold.close()?;
    let cold = Vault::open_with_clock(&cold_path, "pw", clock)?;
    assert_eq!(cold.list_file_entries("")?, entries);
    assert_eq!(cold.read_file("race")?, b"second concurrent body");
    cold.fsck(true)?;
    Ok(())
}

#[test]
fn pending_flush_before_remote_and_authority() -> Result<()> {
    for trigger in ["remote", "authority", "retirement", "barrier"] {
        let root = tempfile::tempdir()?;
        let clock = TestClock::new();
        let source = Vault::create_with_clock(root.path().join("source"), "pw", clock.clone())?;
        deferred(&source)?;
        let peer = enroll(&source, &root.path().join("peer"), clock.clone())?;
        source.write_file("history", b"old body")?;
        let old = source.head("history")?.version;
        acknowledge(&source)?;
        source.write_file("history", b"current body")?;
        acknowledge(&source)?;
        import_all(&source, &peer)?;
        let before = latest(&source)?.seq;
        clock.set(10);
        source.write_file("pending", b"pending before boundary")?;
        let pending_id = source.head("pending")?.version;
        assert_eq!(source.pending_record_count()?, 1);
        assert_eq!(latest(&source)?.seq, before);
        clock.set(20);
        match trigger {
            "remote" => {
                peer.write_file("remote", b"concurrent remote body")?;
                peer.flush_pending_records()?;
                import_all(&peer, &source)?;
            }
            "authority" => {
                let member = PendingDevice::new("boundary enrollment")?;
                source.enroll_device(&member.request()?)?;
            }
            "retirement" => {
                source.purge_version(&old)?;
            }
            "barrier" => {
                source.flush_pending_records()?;
            }
            _ => return Err(Error::Corrupted("Unknown contract boundary".into())),
        }
        assert_eq!(source.pending_record_count()?, 0, "{trigger}");
        let own = source.device_id()?;
        let (_, bytes) = source
            .segment(&own, before + 1)?
            .ok_or_else(|| Error::Corrupted("Boundary lost pending source".into()))?;
        let pending = decode(&source, &bytes)?;
        assert_eq!(pending.records.len(), 1, "{trigger}");
        assert!(matches!(&pending.records[0], IndexRecord::Version(v) if v.id == pending_id));
        assert_eq!(pending.record_commit(0)?.commit_time_ms, BASE_EPOCH_MS + 10);
        if trigger == "remote" {
            let peer_id = peer.device_id()?;
            assert!(pending.causality.listed.iter().all(|p| p.device != peer_id));
        }
        if matches!(trigger, "authority" | "retirement") {
            assert_eq!(latest(&source)?.seq, before + 2, "{trigger}");
            assert!(!matches!(
                &latest(&source)?.records[0],
                IndexRecord::Version(_)
            ));
        }
        assert_eq!(source.read_file("pending")?, b"pending before boundary");
        source.fsck(true)?;
    }
    Ok(())
}

fn reseal_later(
    vault: &Vault,
    mut original: Segment,
    offset_ms: u64,
    previous_hash: Option<[u8; 32]>,
) -> Result<Vec<u8>> {
    original.time_ms = BASE_EPOCH_MS + offset_ms;
    if let Some(hash) = previous_hash {
        original.prev = Some(hash);
    }
    let inner = vault.lock_inner()?;
    let key = inner
        .index_keys
        .get(&original.epoch)
        .ok_or_else(|| Error::Corrupted("Missing resealing key".into()))?;
    segment::encode(&original, key, inner.device()?)
}

#[test]
fn pending_batch_preserves_time_order_and_retirement() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let source = Vault::create_with_clock(root.path().join("batch"), "pw", clock.clone())?;
    deferred(&source)?;
    let peer = enroll(&source, &root.path().join("concurrent"), clock.clone())?;
    source.add_content_source(peer.cached_ciphertext_source()?)?;
    source.write_file("race", b"common base")?;
    import_all(&source, &peer)?;
    clock.set(10);
    source.write_file("race", b"committed at ten")?;
    let at_ten = source.head("race")?.version;
    clock.set(11);
    source.write_file("auxiliary", b"second batch ordinal")?;
    let at_eleven = source.head("auxiliary")?.version;
    assert_eq!(source.pending_record_count()?, 2);
    clock.set(20);
    peer.write_file("race", b"committed at twenty")?;
    peer.flush_pending_records()?;
    clock.set(30);
    source.flush_pending_records()?;
    let batch = latest(&source)?;
    assert_eq!(batch.time_ms, BASE_EPOCH_MS + 30);
    assert_eq!(batch.records.len(), 2);
    assert_eq!(batch.record_commit(0)?.commit_time_ms, BASE_EPOCH_MS + 10);
    assert_eq!(batch.record_commit(1)?.commit_time_ms, BASE_EPOCH_MS + 11);
    {
        let inner = source.lock_inner()?;
        let tx = inner.db.read()?;
        for (ordinal, id) in [at_ten, at_eleven].into_iter().enumerate() {
            let stored = tx
                .version(&id)?
                .ok_or_else(|| Error::VersionNotFound(id.to_string()))?;
            assert_eq!(stored.seq, batch.seq);
            assert_eq!(stored.ordinal, ordinal as u32);
            assert_eq!(stored.time_ms, BASE_EPOCH_MS + 10 + ordinal as u64);
        }
    }
    import_all(&peer, &source)?;
    import_all(&source, &peer)?;
    assert_eq!(source.read_file("race")?, b"committed at twenty");
    assert_eq!(peer.read_file("race")?, b"committed at twenty");
    assert_eq!(heads(&source, "race")?.len(), 2);
    assert_eq!(heads(&source, "race")?, heads(&peer, "race")?);

    // Two valid publication schedules of the same retirement/cancellation facts.
    // Both controls are physically sealed after the captured grace deadline.
    clock.set(0);
    let retirement = Vault::create_with_clock(root.path().join("retirement"), "pw", clock.clone())?;
    let normal = enroll(&retirement, &root.path().join("normal"), clock.clone())?;
    let late = enroll(&retirement, &root.path().join("late"), clock.clone())?;
    retirement.set_retention_policy(RetentionPolicy {
        version_max_age_ms: 1_000_000,
        trash_max_age_ms: 1_000_000,
        grace_ms: 100,
        local_drop_margin_ms: 0,
        store_gc_delay_ms: 0,
        ..Default::default()
    })?;
    clock.set(10);
    retirement.write_file("history", b"historical body")?;
    let old = retirement.head("history")?.version;
    acknowledge(&retirement)?;
    clock.set(20);
    retirement.write_file("history", b"current body")?;
    acknowledge(&retirement)?;
    let prefix = retirement.export_segments_since(&[])?;
    clock.set(100);
    let proposal = retirement
        .purge_version(&old)?
        .ok_or_else(|| Error::not_found("retirement proposal"))?;
    let original_proposal = latest(&retirement)?;
    clock.set(199);
    retirement.cancel_retirement(&proposal)?;
    let original_cancel = latest(&retirement)?;
    let late_proposal = reseal_later(&retirement, original_proposal.clone(), 5_000, None)?;
    let late_cancel = reseal_later(
        &retirement,
        original_cancel.clone(),
        9_000,
        Some(segment::segment_hash(&late_proposal)),
    )?;
    assert_eq!(
        decode(&retirement, &late_proposal)?.record_commits,
        original_proposal.record_commits
    );
    assert_eq!(
        decode(&retirement, &late_cancel)?.record_commits,
        original_cancel.record_commits
    );
    assert_eq!(
        decode(&retirement, &late_cancel)?.record_bodies,
        original_cancel.record_bodies
    );
    clock.set(100_000);
    for reader in [&normal, &late] {
        for (_, bytes) in &prefix {
            let outcome = reader.import_segment(bytes)?;
            assert!(matches!(
                outcome,
                ImportOutcome::Imported | ImportOutcome::Duplicate
            ));
        }
    }
    import_all(&retirement, &normal)?;
    assert_eq!(
        late.import_segment(&late_proposal)?,
        ImportOutcome::Imported
    );
    assert_eq!(late.import_segment(&late_cancel)?, ImportOutcome::Imported);
    for reader in [&normal, &late] {
        let proposals = reader.retirements()?;
        assert_eq!(proposals.len(), 1);
        assert_eq!(proposals[0].state, RetirementState::Cancelled);
        {
            let inner = reader.lock_inner()?;
            let tx = inner.db.read()?;
            let saved: crate::core::index::retirement::Retirement = tx
                .get_sealed(Table::Retirements, &proposal.0)?
                .ok_or_else(|| Error::not_found("retained proposal"))?;
            assert_eq!(saved.pending_since_ms, BASE_EPOCH_MS + 100);
            assert_eq!(saved.effect_ms(), BASE_EPOCH_MS + 200);
            let cancelled: Vec<crate::core::index::retirement::Cancellation> = tx
                .get_sealed(Table::RetirementCancels, &proposal.0)?
                .ok_or_else(|| Error::not_found("retained cancellation"))?;
            assert_eq!(cancelled.len(), 1);
            assert_eq!(cancelled[0].time_ms, BASE_EPOCH_MS + 199);
        }
        reader.maintain_retirements()?;
        let mut bytes = Vec::new();
        reader.read_version_to_writer(&old, &mut bytes)?;
        assert_eq!(bytes, b"historical body");
        assert_eq!(reader.file_history("history")?.len(), 2);
        reader.fsck(true)?;
    }
    source.fsck(true)?;
    peer.fsck(true)?;
    Ok(())
}

#[test]
fn ordinary_directory_and_attribute_mutations_do_not_seal_the_pending_tail() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let source = Vault::create_with_clock(root.path().join("source"), "pw", clock)?;
    deferred(&source)?;
    source.flush_pending_records()?;
    let frontier = source.local_frontier()?;

    source.create_directory("folder")?;
    assert_eq!(source.local_frontier()?, frontier);
    source.set_attribute("folder", "user.note", b"directory")?;
    assert_eq!(
        source.attribute("folder", "user.note")?,
        Some(b"directory".to_vec())
    );
    assert_eq!(source.local_frontier()?, frontier);
    source.write_file("folder/file", b"body")?;
    source.set_attribute("folder/file", "user.note", b"file")?;
    assert_eq!(
        source.attribute("folder/file", "user.note")?,
        Some(b"file".to_vec())
    );
    assert_eq!(source.local_frontier()?, frontier);
    source.rename_directory("folder", "renamed", false)?;
    assert_eq!(
        source.attribute("renamed/file", "user.note")?,
        Some(b"file".to_vec())
    );
    assert_eq!(source.local_frontier()?, frontier);
    assert!(source.pending_record_count()? >= 5);
    source.flush_pending_records()?;
    assert_eq!(source.pending_record_count()?, 0);
    assert_eq!(source.local_frontier()?[0].seq, frontier[0].seq + 1);
    Ok(())
}

#[test]
fn buffered_local_flush_fsync_and_release_do_not_force_index_publication() -> Result<()> {
    for operation in ["flush", "fsync", "release"] {
        let root = tempfile::tempdir()?;
        let clock = TestClock::new();
        let source = Vault::create_with_clock(root.path().join("source"), "pw", clock)?;
        deferred(&source)?;
        source.flush_pending_records()?;
        let frontier = source.local_frontier()?;
        let file = source.open_file_handle_with_options("file", true, true, true)?;
        file.write_range(0, b"durable local body")?;
        match operation {
            "flush" => file.flush()?,
            "fsync" => file.fsync()?,
            "release" => file.release()?,
            _ => unreachable!(),
        }
        assert_eq!(source.read_file("file")?, b"durable local body");
        assert_eq!(
            source.local_frontier()?,
            frontier,
            "{operation} sealed the local tail"
        );
        assert!(source.pending_record_count()? > 0);
        source.flush_pending_records()?;
        assert_eq!(source.pending_record_count()?, 0);
        assert!(source.local_frontier()?[0].seq > frontier[0].seq);
    }
    Ok(())
}

#[test]
fn pending_sync_position_stores_absolute_and_encodes_relative_at_seal_time() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let source = Vault::create_with_clock(root.path().join("source"), "pw", clock)?;
    deferred(&source)?;
    let own = source.device_id()?;
    // Queue a SyncPosition while deferred publication is active.
    assert!(source.publish_sync_position()?);
    assert_eq!(source.pending_record_count()?, 1);

    // Table::Pending MUST store expanded (absolute) positions (`rest_at_base == false`)
    // rather than pre-encoding against an ephemeral head anchor.
    {
        let inner = source.lock_inner()?;
        let tx = inner.db.read()?;
        let pending = crate::core::storage::pending::load(&tx, own)?;
        assert_eq!(pending.records.len(), 1);
        let IndexRecord::SyncPosition(pos) = &pending.records[0] else {
            return Err(Error::Corrupted("Expected pending SyncPosition".into()));
        };
        assert!(!pos.content.rest_at_base);
        assert_eq!(pos.content.entries, vec![(own, 1)]);
        assert!(pos.stores.iter().all(|(_, list)| !list.rest_at_base));

        // Even if the sealing anchor cut advances to a higher sequence before
        // sealing, encoding the stored absolute position against the new cut
        // preserves exact coverage and never fabricates unseen sequences.
        let advanced_cut = BTreeMap::from([(own, 5), (DeviceId([9; 32]), 7)]);
        let encoded = super::super::positions::encode_sync_position_for_base(pos, &advanced_cut);
        assert_eq!(
            encoded.content.expand(&advanced_cut),
            BTreeMap::from([(own, 1)])
        );
    }

    // Flushing seals against `base_anchor == genesis_hash` (`{ own: 1 }`),
    // so `content` encodes in 0 entries with `rest_at_base = true`.
    source.flush_pending_records()?;
    let sealed = latest(&source)?;
    let IndexRecord::SyncPosition(pos) = &sealed.records[0] else {
        return Err(Error::Corrupted("Expected sealed SyncPosition".into()));
    };
    assert!(pos.content.rest_at_base);
    assert!(pos.content.entries.is_empty());
    Ok(())
}
