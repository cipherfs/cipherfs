// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::RetireReason;
use crate::core::index::retirement as r;
use crate::core::storage::{local_value_pages as pages, metadata_store::MetadataStore};

fn isolate(name: &str) -> Result<bool> {
    if std::env::var("CIPHERFS_PROPOSAL_SOURCE_CHILD").as_deref() == Ok(name) {
        return Ok(false);
    }
    let path = format!("core::storage::proposal_input::tests::{name}");
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", &path, "--nocapture", "--test-threads=1"])
        .env("CIPHERFS_PROPOSAL_SOURCE_CHILD", name)
        .output()?;
    println!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
    Ok(true)
}
fn proposal(count: usize) -> r::Retirement {
    r::Retirement {
        id: RetirementId([8; 32]),
        targets: (0..count)
            .map(|n| {
                let mut id = [0; 32];
                id[24..].copy_from_slice(&(n as u64).to_be_bytes());
                VersionId(id)
            })
            .collect(),
        reason: RetireReason::Policy,
        pending_since_ms: 17,
        grace_ms: 13,
        local_drop_margin_ms: 14,
        store_gc_delay_ms: 15,
        device: crate::core::crypto::DeviceKey::from_seed(&[5; 32])
            .unwrap()
            .device_id(),
        seq: 21,
        time_ms: 17,
    }
}
fn key(id: &RetirementId) -> Vec<u8> {
    let mut key = PREFIX.to_vec();
    key.extend_from_slice(&id.0);
    key
}
fn checkpoint(store: &MetadataStore, id: &RetirementId) -> Result<Option<Vec<u8>>> {
    store.read()?.get_raw(Table::Settings, &key(id))
}
fn step(
    store: &MetadataStore,
    id: &RetirementId,
    requests: &[Request],
    preload: bool,
) -> Result<Vec<Option<View>>> {
    let before = checkpoint(store, id)?;
    let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.write()?;
    let mut budget = ByteBudget::default();
    if preload {
        for _ in 0..3 {
            assert!(
                SourceReader::open_scan(&tx, Table::Settings, b"caller-root", &[], &mut budget)?
                    .is_some()
            );
        }
    }
    let mut session = Session::new(&tx);
    let mut output = Vec::new();
    let mut fault = None;
    for request in requests {
        match session.read(id, *request, &mut budget) {
            Ok(result) => output.push(result),
            Err(error) => {
                fault = Some(error);
                break;
            }
        }
    }
    drop(session);
    tx.commit()?;
    let work = measurement.finish();
    assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
    assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
    if let Some(error) = fault {
        assert_eq!(
            checkpoint(store, id)?,
            before,
            "A handled source fault must not publish its checkpoint"
        );
        return Err(error);
    }
    if let Some(sealed) = checkpoint(store, id)? {
        assert!(sealed.len() < 32768);
    }
    Ok(output)
}
fn only(values: Vec<Option<View>>) -> Result<Option<View>> {
    if values.len() != 1 {
        return Err(error("Expected one proposal observation"));
    }
    Ok(values.into_iter().next().flatten())
}
fn assert_metadata(view: &View, native: &r::Retirement) {
    assert_eq!(view.id, native.id);
    assert_eq!(view.metadata.author, native.device.0);
    assert_eq!(view.metadata.sequence, native.seq);
    assert_eq!(view.metadata.time_epoch_ms, native.time_ms);
    assert_eq!(
        view.metadata.pending_since_epoch_ms,
        native.pending_since_ms
    );
    assert_eq!(view.metadata.grace_ms, native.grace_ms);
    assert_eq!(view.effect_ms(), native.effect_ms());
    assert_eq!(view.local_drop_margin_ms(), native.local_drop_margin_ms());
    assert_eq!(view.store_gc_delay_ms(), native.store_gc_delay_ms());
    assert_eq!(view.target_count, native.targets.len() as u64);
}

#[test]
fn proposal_sources_reopen_and_seek_real_ordinals_membership_and_eof() -> Result<()> {
    if isolate("proposal_sources_reopen_and_seek_real_ordinals_membership_and_eof")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let native = proposal(4097);
    let tx = store.write()?;
    tx.put_sealed(Table::Retirements, &native.id.0, &native)?;
    tx.commit()?;
    let first = only(step(&store, &native.id, &[Request::Ordinal(0)], false)?)?
        .ok_or_else(|| error("Small proposal did not finish"))?;
    assert_metadata(&first, &native);
    assert_eq!(first.target, native.targets.first().copied());
    // One immutable writer reuses its authenticated source page across 1024 seeks.
    let requests: Vec<_> = (1..=1024).map(Request::Ordinal).collect();
    let views = step(&store, &native.id, &requests, false)?;
    assert_eq!(views.len(), 1024);
    for (index, view) in views.into_iter().enumerate() {
        assert_eq!(
            view.ok_or_else(|| error("Sequential seek yielded"))?.target,
            Some(native.targets[index + 1])
        );
    }
    for request in [
        Request::Ordinal(4096),
        Request::Ordinal(4097),
        Request::Ordinal(0),
        Request::Target(native.targets[2048]),
        Request::Target(VersionId([9; 32])),
    ] {
        drop(store);
        store = MetadataStore::open(&path)?;
        store.unlock(&[7; 32], false)?;
        let view = only(step(&store, &native.id, &[request], false)?)?
            .ok_or_else(|| error("Proposal seek did not finish"))?;
        assert_metadata(&view, &native);
        match request {
            Request::Ordinal(n) => assert_eq!(view.target, native.targets.get(n as usize).copied()),
            Request::Target(id) => {
                assert_eq!(view.target, native.targets.contains(&id).then_some(id))
            }
        }
    }
    Ok(())
}

#[test]
fn proposal_sources_block_late_page_faults_and_revalidate_changed_generations() -> Result<()> {
    if isolate("proposal_sources_block_late_page_faults_and_revalidate_changed_generations")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let mut store = MetadataStore::create(directory.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let native = proposal(131073);
    let wanted = *native
        .targets
        .last()
        .ok_or_else(|| error("Missing last target"))?;
    let tx = store.write()?;
    tx.put_sealed(Table::Retirements, &native.id.0, &native)?;
    tx.commit()?;
    assert!(only(step(&store, &native.id, &[Request::Target(wanted)], false)?)?.is_none());
    let tx = store.write()?;
    let pages = pages::owned_pages(&tx, Table::Retirements, &native.id.0)?;
    let last = pages.last().ok_or_else(|| error("Missing proposal tail"))?;
    let sealed = tx
        .get_raw(Table::LocalValuePages, last)?
        .ok_or_else(|| error("Missing proposal tail bytes"))?;
    tx.remove_raw(Table::LocalValuePages, last)?;
    tx.commit()?;
    let mut failed = false;
    for _ in 0..16 {
        if step(&store, &native.id, &[Request::Target(wanted)], false).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed);
    let tx = store.write()?;
    tx.put_raw(Table::LocalValuePages, last, &sealed)?;
    tx.commit()?;
    let mut ready = None;
    for _ in 0..16 {
        ready = only(step(&store, &native.id, &[Request::Target(wanted)], false)?)?;
        if ready.is_some() {
            break;
        }
    }
    assert_eq!(
        ready
            .ok_or_else(|| error("Restored proposal did not finish"))?
            .target,
        Some(wanted)
    );
    let mut changed = native.clone();
    changed.targets.clear();
    let tx = store.write()?;
    tx.put_sealed(Table::Retirements, &native.id.0, &changed)?;
    tx.commit()?;
    let view = only(step(&store, &native.id, &[Request::Target(wanted)], false)?)?
        .ok_or_else(|| error("Changed proposal did not finish"))?;
    assert!(view.target.is_none());
    assert_eq!(view.target_count, 0);
    Ok(())
}

fn field(number: u32, bytes: &[u8], output: &mut Vec<u8>) {
    prost::encoding::encode_varint(u64::from(number) << 3 | 2, output);
    prost::encoding::encode_varint(bytes.len() as u64, output);
    output.extend_from_slice(bytes);
}
#[test]
fn proposal_sources_fragmented_digest_progress_with_other_roots_and_reopen() -> Result<()> {
    if isolate("proposal_sources_fragmented_digest_progress_with_other_roots_and_reopen")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    // Include enough canonical target digests so the final target straddles the
    // page-zero / page-one boundary of the closed local RetirementStateRow.
    let target_ordinal = (LOCAL_VALUE_PAGE_BYTES - 40) / 38;
    let native = proposal(target_ordinal + 1);
    let row = native.encode_wire()?;
    assert!(row.len() > LOCAL_VALUE_PAGE_BYTES);
    let expected = r::Retirement::decode_wire(&row)?;
    let tx = store.write()?;
    pages::write(&tx, Table::Retirements, &native.id.0, &row)?;
    tx.put_sealed(Table::Settings, b"caller-root", &vec![3u8; 900 * 1024])?;
    tx.commit()?;
    let mut ready = None;
    for pass in 0..32 {
        if pass > 0 {
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
        }
        ready = only(step(
            &store,
            &native.id,
            &[Request::Ordinal(target_ordinal as u64)],
            true,
        )?)?;
        if ready.is_some() {
            break;
        }
    }
    let view = ready.ok_or_else(|| error("Fragmented proposal failed to advance"))?;
    assert_metadata(&view, &expected);
    assert_eq!(view.target, native.targets.get(target_ordinal).copied());
    Ok(())
}

#[test]
fn proposal_sources_native_merged_metadata_and_corrupt_fields_fail_atomically() -> Result<()> {
    if isolate("proposal_sources_native_merged_metadata_and_corrupt_fields_fail_atomically")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let mut store = MetadataStore::create(directory.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let native = proposal(2);
    let canonical = native.encode_wire()?;
    let mut merged = canonical.clone();
    field(
        1,
        &shared::Digest {
            algorithm: 0,
            value: Vec::new(),
        }
        .encode_to_vec(),
        &mut merged,
    );
    field(
        1,
        &shared::Digest {
            algorithm: 1,
            value: Vec::new(),
        }
        .encode_to_vec(),
        &mut merged,
    );
    field(
        6,
        &shared::PublicKey::default().encode_to_vec(),
        &mut merged,
    );
    let mut large = native.clone();
    large.grace_ms = (1u64 << 32) + 3;
    for bytes in [canonical.clone(), large.encode_wire()?] {
        let expected = r::Retirement::decode_wire(&bytes)?;
        let tx = store.write()?;
        pages::write(&tx, Table::Retirements, &native.id.0, &bytes)?;
        tx.commit()?;
        let view = only(step(&store, &native.id, &[Request::Ordinal(1)], false)?)?
            .ok_or_else(|| error("Proposal did not finish"))?;
        assert_metadata(&view, &expected);
        assert_eq!(view.target, Some(expected.targets[1]));
    }
    let mut wrong_wire = canonical.clone();
    field(4, b"", &mut wrong_wire);
    wrong_wire.extend_from_slice(&[32, 17]);
    let mut wrong_reason = canonical.clone();
    wrong_reason.extend_from_slice(&[24, 0]);
    let mut bad_key = canonical.clone();
    field(
        6,
        &shared::PublicKey {
            algorithm: 2,
            value: vec![5; 32],
        }
        .encode_to_vec(),
        &mut bad_key,
    );
    for bytes in [merged, wrong_wire, wrong_reason, bad_key] {
        assert!(r::Retirement::decode_wire(&bytes).is_err());
        let tx = store.write()?;
        pages::write(&tx, Table::Retirements, &native.id.0, &bytes)?;
        tx.commit()?;
        assert!(step(&store, &native.id, &[Request::Ordinal(1)], false).is_err());
    }
    let mut bad_order = native.clone();
    bad_order.targets.reverse();
    let tx = store.write()?;
    tx.put_sealed(Table::Retirements, &native.id.0, &bad_order)?;
    tx.commit()?;
    assert!(step(&store, &native.id, &[Request::Ordinal(0)], false).is_err());
    Ok(())
}

#[test]
fn proposal_sources_resume_owner_before_earlier_rejection_and_cancel_atomically() -> Result<()> {
    if isolate("proposal_sources_resume_owner_before_earlier_rejection_and_cancel_atomically")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let native = proposal(131073);
    let own = native.device;
    let target = *native
        .targets
        .last()
        .ok_or_else(|| error("Missing proposal final target"))?;
    let tx = store.write()?;
    crate::core::storage::retirement_work::register(&tx, &native)?;
    tx.put_sealed(Table::Retirements, &native.id.0, &native)?;
    for (key, _) in tx.range_raw(Table::RetireWork, &[], None, 4)? {
        tx.put_sealed(Table::RetireWork, &key, &(native.targets.len() as u64 - 1))?;
    }
    tx.commit()?;
    let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.write()?;
    crate::core::storage::retirement_work::process_due(&tx, own, 2 * r::DAY_MS)?;
    tx.commit()?;
    let work = measurement.finish();
    assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
    let tx = store.read()?;
    let owner: Vec<u8> = tx
        .get_sealed(Table::Settings, b"retirement-proposal-owner/v1")?
        .ok_or_else(|| error("Missing proposal owner"))?;
    let before: pb::LocalProposalScan = tx
        .get_sealed(Table::Settings, &key(&native.id))?
        .ok_or_else(|| error("Missing proposal progress"))?;
    assert_eq!(owner[8..40], native.id.0);
    assert_eq!(before.phase, P_FIELDS);
    drop(tx);
    let earlier = r::Retirement {
        id: RetirementId([0; 32]),
        targets: vec![target],
        ..native.clone()
    };
    let tx = store.write()?;
    crate::core::storage::retirement_work::register(&tx, &earlier)?;
    tx.put_sealed(Table::Retirements, &earlier.id.0, &earlier)?;
    for (key, _) in tx.range_raw(Table::RetireWork, &[], None, 8)? {
        if key[8..40] == earlier.id.0 {
            tx.remove_raw(Table::RetireWork, &key)?;
        }
    }
    let mut rejection = 0u64.to_be_bytes().to_vec();
    rejection.extend_from_slice(&earlier.id.0);
    rejection.push(2);
    rejection.extend_from_slice(&target.0);
    tx.put_sealed(Table::RetireWork, &rejection, &0u64)?;
    tx.commit()?;
    drop(store);
    store = MetadataStore::open(&path)?;
    store.unlock(&[7; 32], false)?;
    let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.write()?;
    crate::core::storage::retirement_work::process_due(&tx, own, 2 * r::DAY_MS)?;
    tx.commit()?;
    let work = measurement.finish();
    assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
    assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
    let tx = store.read()?;
    let after: pb::LocalProposalScan = tx
        .get_sealed(Table::Settings, &key(&native.id))?
        .ok_or_else(|| error("Missing resumed proposal"))?;
    assert!(
        after.target_count > before.target_count
            || after.input_bytes.as_ref().is_some_and(|r| r.next_page > 0)
    );
    assert!(tx.get_raw(Table::Settings, &key(&earlier.id))?.is_none());
    assert!(tx.get_raw(Table::RetireWork, &rejection)?.is_some());
    drop(tx);
    let tx = store.write()?;
    tx.put_sealed(
        Table::RetirementCancels,
        &native.id.0,
        &vec![r::Cancellation {
            device: own,
            seq: 22,
            time_ms: 0,
        }],
    )?;
    crate::core::storage::retirement_work::cancel_queued(&tx, &native)?;
    assert!(
        tx.get_raw(Table::Settings, b"retirement-proposal-owner/v1")?
            .is_none()
    );
    tx.commit()?;
    Ok(())
}

#[test]
fn rejects_unspecified_phase() {
    assert!(validate(&pb::LocalProposalScan::default()).is_err());
    assert!(validate(&fresh()).is_ok());
    let mut explicit_zero = fresh();
    explicit_zero.request_kind = Some(0);
    assert!(validate(&explicit_zero).is_err());
}
