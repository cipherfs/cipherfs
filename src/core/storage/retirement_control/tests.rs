// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::retirement as r;
use crate::core::storage::{local_value_pages as pages, metadata_store::MetadataStore};
use crate::core::wire::generated as shared;
use std::collections::BTreeSet;

fn isolate(name: &str) -> Result<bool> {
    if std::env::var("CIPHERFS_CONTROL_SOURCE_CHILD").as_deref() == Ok(name) {
        return Ok(false);
    }
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            &format!("core::storage::retirement_control::tests::{name}"),
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CIPHERFS_CONTROL_SOURCE_CHILD", name)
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
fn key(kind: i32, id: &RetirementId) -> Vec<u8> {
    let mut key = PREFIX.to_vec();
    key.push(kind as u8);
    key.extend_from_slice(&id.0);
    key
}
fn checkpoint(store: &MetadataStore, kind: i32, id: &RetirementId) -> Result<Option<Vec<u8>>> {
    store.read()?.get_raw(Table::Settings, &key(kind, id))
}
fn step(
    store: &MetadataStore,
    kind: i32,
    id: &RetirementId,
    requests: &[Option<VersionId>],
    preload: bool,
) -> Result<Vec<Option<(Option<u64>, bool)>>> {
    let before = checkpoint(store, kind, id)?;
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
    for target in requests {
        match session.read(kind, id, *target, &mut budget) {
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
            checkpoint(store, kind, id)?,
            before,
            "Handled fault published a failed checkpoint"
        );
        return Err(error);
    }
    if let Some(sealed) = checkpoint(store, kind, id)? {
        assert!(sealed.len() < CHECKPOINT_MAX_BYTES);
    }
    Ok(output)
}
fn only(values: Vec<Option<(Option<u64>, bool)>>) -> Result<Option<(Option<u64>, bool)>> {
    if values.len() != 1 {
        return Err(error("Expected one control result"));
    }
    Ok(values.into_iter().next().flatten())
}
fn version(n: u64) -> VersionId {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    VersionId(bytes)
}
fn field(number: u32, bytes: &[u8], output: &mut Vec<u8>) {
    prost::encoding::encode_varint(u64::from(number) << 3 | 2, output);
    prost::encoding::encode_varint(bytes.len() as u64, output);
    output.extend_from_slice(bytes);
}

#[test]
fn control_sources_native_merged_fields_minimum_zero_and_rejected_order() -> Result<()> {
    if isolate("control_sources_native_merged_fields_minimum_zero_and_rejected_order")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let mut store = MetadataStore::create(directory.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let id = RetirementId([8; 32]);
    let mut record = crate::core::wire::metadata_generated::RetirementCancellationEntry {
        device_id: crate::core::crypto::DeviceKey::from_seed(&[5; 32])?
            .device_id()
            .0
            .to_vec(),
        sequence: u64::MAX,
        sealed_epoch_ms: 11,
    }
    .encode_to_vec();
    field(
        1,
        &shared::PublicKey::default().encode_to_vec(),
        &mut record,
    );
    let mut truncated = vec![8];
    prost::encoding::encode_varint((1u64 << 32) + 1, &mut truncated);
    field(1, &truncated, &mut record);
    record.extend_from_slice(&[24, 0]);
    let mut merged = Vec::new();
    field(1, &record, &mut merged);
    assert!(Vec::<r::Cancellation>::decode_wire(&merged).is_err());
    let tx = store.write()?;
    pages::write(&tx, Table::RetirementCancels, &id.0, &merged)?;
    tx.commit()?;
    assert!(step(&store, CANCEL, &id, &[None], false).is_err());
    let empty = Vec::<r::Cancellation>::new().encode_wire()?;
    let late = vec![r::Cancellation {
        device: crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id(),
        seq: 3,
        time_ms: 9,
    }]
    .encode_wire()?;
    for bytes in [empty, late] {
        let expected = Vec::<r::Cancellation>::decode_wire(&bytes)?
            .iter()
            .map(|c| c.time_ms)
            .min();
        let tx = store.write()?;
        pages::write(&tx, Table::RetirementCancels, &id.0, &bytes)?;
        tx.commit()?;
        assert_eq!(
            only(step(&store, CANCEL, &id, &[None], false)?)?,
            Some((expected, false))
        );
        let tx = store.write()?;
        let mut session = Session::new(&tx);
        let mut budget = ByteBudget::default();
        // Any authenticated cancellation cancels, however late its time.
        assert_eq!(
            session.cancelled(&id, &mut budget)?,
            Some(expected.is_some())
        );
        drop(session);
        tx.commit()?;
    }
    let mut duplicate_key = shared::PublicKey {
        algorithm: 1,
        value: crate::core::crypto::DeviceKey::from_seed(&[5; 32])?
            .device_id()
            .0
            .to_vec(),
    }
    .encode_to_vec();
    duplicate_key.extend_from_slice(&[8, 1]);
    let mut duplicate_key_record = Vec::new();
    field(1, &duplicate_key, &mut duplicate_key_record);
    duplicate_key_record.extend_from_slice(&[16, 1]);
    for record in [
        crate::core::wire::metadata_generated::RetirementCancellationEntry::default()
            .encode_to_vec(),
        vec![10, 0],
        vec![16, 1, 10, 2, 8, 2],
        vec![26, 0],
        duplicate_key_record,
    ] {
        let mut bytes = Vec::new();
        field(1, &record, &mut bytes);
        assert!(Vec::<r::Cancellation>::decode_wire(&bytes).is_err());
        let tx = store.write()?;
        pages::write(&tx, Table::RetirementCancels, &id.0, &bytes)?;
        tx.commit()?;
        assert!(step(&store, CANCEL, &id, &[None], false).is_err());
    }
    for targets in [vec![version(2), version(1)], vec![version(1), version(1)]] {
        let bytes = targets.encode_wire()?;
        assert!(BTreeSet::<VersionId>::decode_wire(&bytes).is_err());
        let tx = store.write()?;
        pages::write(&tx, Table::RetirementRejected, &id.0, &bytes)?;
        tx.commit()?;
        assert!(step(&store, REJECTED, &id, &[Some(version(1))], false).is_err());
    }
    // A valid earlier member cannot hide a malformed later native digest.
    let mut bytes = vec![version(1)].encode_wire()?;
    field(1, &shared::Digest::default().encode_to_vec(), &mut bytes);
    assert!(BTreeSet::<VersionId>::decode_wire(&bytes).is_err());
    let tx = store.write()?;
    pages::write(&tx, Table::RetirementRejected, &id.0, &bytes)?;
    tx.commit()?;
    assert!(step(&store, REJECTED, &id, &[Some(version(1))], false).is_err());
    Ok(())
}

#[test]
fn rejected_sources_reopen_forward_backward_absent_and_changed_generations() -> Result<()> {
    if isolate("rejected_sources_reopen_forward_backward_absent_and_changed_generations")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let id = RetirementId([8; 32]);
    let native: BTreeSet<_> = (0..4097).map(|n| version(n * 2)).collect();
    let tx = store.write()?;
    tx.put_sealed(Table::RetirementRejected, &id.0, &native)?;
    tx.commit()?;
    assert_eq!(
        only(step(&store, REJECTED, &id, &[Some(version(0))], false)?)?,
        Some((None, true))
    );
    let requests: Vec<_> = (1..=1024).map(|n| Some(version(n * 2))).collect();
    let values = step(&store, REJECTED, &id, &requests, false)?;
    assert_eq!(values.len(), 1024);
    assert!(values.iter().all(|v| *v == Some((None, true))));
    for wanted in [
        version(8192),
        version(8193),
        version(0),
        version(4095),
        version(4096),
    ] {
        drop(store);
        store = MetadataStore::open(&path)?;
        store.unlock(&[7; 32], false)?;
        assert_eq!(
            only(step(&store, REJECTED, &id, &[Some(wanted)], false)?)?,
            Some((None, native.contains(&wanted)))
        );
    }
    let tx = store.write()?;
    tx.put_sealed(
        Table::RetirementRejected,
        &id.0,
        &BTreeSet::<VersionId>::new(),
    )?;
    tx.commit()?;
    assert_eq!(
        only(step(&store, REJECTED, &id, &[Some(version(4096))], false)?)?,
        Some((None, false))
    );
    let tx = store.write()?;
    tx.remove_raw(Table::RetirementRejected, &id.0)?;
    tx.commit()?;
    assert_eq!(
        only(step(&store, REJECTED, &id, &[Some(version(0))], false)?)?,
        Some((None, false))
    );
    let tx = store.write()?;
    tx.put_sealed(Table::RetirementRejected, &id.0, &native)?;
    tx.commit()?;
    assert_eq!(
        only(step(&store, REJECTED, &id, &[Some(version(0))], false)?)?,
        Some((None, true))
    );
    let tx = store.write()?;
    reset(&tx)?;
    tx.commit()?;
    assert!(checkpoint(&store, REJECTED, &id)?.is_none());
    Ok(())
}

#[test]
fn control_sources_block_late_faults_before_results_and_restore_after_handled_commit() -> Result<()>
{
    if isolate("control_sources_block_late_faults_before_results_and_restore_after_handled_commit")?
    {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let id = RetirementId([8; 32]);
    let wanted = version(1);
    for kind in [CANCEL, REJECTED] {
        let target = (kind == REJECTED).then_some(wanted);
        let mut bytes = if kind == CANCEL {
            vec![r::Cancellation {
                device: crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id(),
                seq: 3,
                time_ms: 0,
            }]
            .encode_wire()?
        } else {
            BTreeSet::from([wanted]).encode_wire()?
        };
        field(101, &vec![11; 9 * 1024 * 1024], &mut bytes);
        let tx = store.write()?;
        pages::write(&tx, table(kind)?, &id.0, &bytes)?;
        tx.commit()?;
        assert!(only(step(&store, kind, &id, &[target], false)?)?.is_none());
        let tx = store.write()?;
        let owned = pages::owned_pages(&tx, table(kind)?, &id.0)?;
        let last = owned.last().ok_or_else(|| error("Missing control tail"))?;
        let sealed = tx
            .get_raw(Table::LocalValuePages, last)?
            .ok_or_else(|| error("Missing control tail bytes"))?;
        tx.remove_raw(Table::LocalValuePages, last)?;
        tx.commit()?;
        let mut failed = false;
        for _ in 0..16 {
            match step(&store, kind, &id, &[target], false) {
                Ok(result) => assert!(
                    only(result)?.is_none(),
                    "Control result preceded full raw closure"
                ),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
        }
        assert!(failed);
        let tx = store.write()?;
        tx.put_raw(Table::LocalValuePages, last, &sealed)?;
        tx.commit()?;
        let mut ready = None;
        for _ in 0..16 {
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            ready = only(step(&store, kind, &id, &[target], false)?)?;
            if ready.is_some() {
                break;
            }
        }
        assert_eq!(
            ready,
            Some((
                if kind == CANCEL { Some(0) } else { None },
                kind == REJECTED
            ))
        );
    }
    Ok(())
}

#[test]
fn control_sources_fragmented_digest_progress_with_caller_roots_and_reopen() -> Result<()> {
    if isolate("control_sources_fragmented_digest_progress_with_caller_roots_and_reopen")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let id = RetirementId([8; 32]);
    let wanted = version(1);
    for kind in [CANCEL, REJECTED] {
        let mut bytes = Vec::new();
        // The inner 32-byte key/hash is split 16/16 across the first page boundary.
        let body = if kind == CANCEL {
            crate::core::wire::metadata_generated::RetirementCancellationEntry {
                device_id: crate::core::crypto::DeviceKey::from_seed(&[5; 32])?
                    .device_id()
                    .0
                    .to_vec(),
                sequence: 0,
                sealed_epoch_ms: 0,
            }
            .encode_to_vec()
        } else {
            shared::Digest {
                algorithm: 1,
                value: wanted.0.to_vec(),
            }
            .encode_to_vec()
        };
        let prefix = if kind == CANCEL { 8 } else { 6 };
        field(
            101,
            &vec![11; pages::LOCAL_VALUE_PAGE_BYTES - 16 - 5 - prefix],
            &mut bytes,
        );
        field(1, &body, &mut bytes);
        let tx = store.write()?;
        pages::write(&tx, table(kind)?, &id.0, &bytes)?;
        tx.put_sealed(Table::Settings, b"caller-root", &vec![3u8; 900 * 1024])?;
        tx.commit()?;
        let target = (kind == REJECTED).then_some(wanted);
        let mut ready = None;
        for _ in 0..32 {
            ready = only(step(&store, kind, &id, &[target], true)?)?;
            if ready.is_some() {
                break;
            }
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
        }
        assert_eq!(
            ready,
            Some((
                if kind == CANCEL { Some(0) } else { None },
                kind == REJECTED
            ))
        );
    }
    Ok(())
}

#[test]
fn rejects_unspecified_phase() {
    assert!(validate(&pb::LocalRetirementControlScan::default()).is_err());
    assert!(validate(&fresh()).is_ok());
    let mut explicit_zero = fresh();
    explicit_zero.kind = Some(0);
    assert!(validate(&explicit_zero).is_err());
}
