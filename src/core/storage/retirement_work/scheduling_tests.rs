// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::storage::metadata_store::MetadataStore;

fn isolate(name: &str) -> Result<bool> {
    if std::env::var("CIPHERFS_SCHEDULING_CHILD").as_deref() == Ok(name) {
        return Ok(false);
    }
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            &format!("core::storage::retirement_work::scheduling_tests::{name}"),
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CIPHERFS_SCHEDULING_CHILD", name)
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
fn key(deadline: u64, phase: u8) -> Vec<u8> {
    let mut key = deadline.to_be_bytes().to_vec();
    key.extend_from_slice(&[8; 32]);
    key.push(phase);
    if phase == REJECTION {
        key.extend_from_slice(&[9; 32]);
    }
    key
}
fn scheduled(store: &MetadataStore, now: u64) -> Result<bool> {
    let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.read()?;
    let result = has_due(&tx, now);
    drop(tx);
    let work = measurement.finish();
    assert!(work.metadata_value_read_bytes <= 65536);
    assert!(work.metadata_decrypted_bytes <= 65536);
    assert!(work.metadata_scan_row_read_count <= 1);
    assert_eq!(work.metadata_write_transaction_count, 0);
    assert_eq!(work.metadata_commit_count, 0);
    result
}

#[test]
fn scheduling_hints_preserve_future_observation_and_defer_real_authority_to_writer() -> Result<()> {
    if isolate("scheduling_hints_preserve_future_observation_and_defer_real_authority_to_writer")? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let path = root.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    assert!(!scheduled(&store, 0)?);
    let future = key(u64::MAX, LOCAL_DROP);
    let tx = store.write()?;
    tx.put_sealed(Table::RetireWork, &future, &0u64)?;
    tx.commit()?;
    assert!(!scheduled(&store, u64::MAX - 1)?);
    let tx = store.write()?;
    tx.put_sealed(Table::Settings, OBSERVED_TIME_KEY, &u64::MAX)?;
    tx.commit()?;
    drop(store);
    store = MetadataStore::open(&path)?;
    store.unlock(&[7; 32], false)?;
    assert!(scheduled(&store, 0)?);
    // A header without an actual original proposal is only a scheduling hint.
    let before = store.read()?.get_raw(Table::RetireWork, &future)?;
    let tx = store.write()?;
    assert!(process_due(&tx, DeviceId([5; 32]), 0).is_err());
    assert!(
        tx.range_raw(Table::RetiredVersions, &[], None, 1)?
            .is_empty()
    );
    tx.commit()?;
    assert_eq!(store.read()?.get_raw(Table::RetireWork, &future)?, before);
    Ok(())
}

#[test]
fn scheduling_rejects_bad_bounded_headers_missing_owners_and_unbounded_physical_rows() -> Result<()>
{
    if isolate("scheduling_rejects_bad_bounded_headers_missing_owners_and_unbounded_physical_rows")?
    {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let normal = key(0, EFFECT);
    let mut phase = normal.clone();
    phase[40] = 3;
    let mut short = normal.clone();
    short.pop();
    for (key, cursor) in [(phase, 0u64), (short, 0), (key(0, REJECTION), 1)] {
        let tx = store.write()?;
        tx.put_sealed(Table::RetireWork, &key, &cursor)?;
        tx.commit()?;
        assert!(scheduled(&store, 0).is_err());
        let tx = store.write()?;
        tx.remove_raw(Table::RetireWork, &key)?;
        tx.commit()?;
    }
    let tx = store.write()?;
    tx.put_sealed(Table::RetireWork, &normal, &0u64)?;
    tx.commit()?;
    let raw = store.read()?.get_raw(Table::RetireWork, &normal)?.unwrap();
    let mut corrupt = raw.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    let tx = store.write()?;
    tx.put_raw(Table::RetireWork, &normal, &corrupt)?;
    tx.commit()?;
    assert!(scheduled(&store, 0).is_err());
    let tx = store.write()?;
    tx.put_raw(Table::RetireWork, &normal, &raw)?;
    tx.put_sealed(Table::Settings, PROPOSAL_OWNER_KEY, &key(0, LOCAL_DROP))?;
    tx.commit()?;
    assert!(scheduled(&store, 0).is_err());
    let tx = store.write()?;
    tx.put_sealed(Table::Settings, PROPOSAL_OWNER_KEY, &key(1, LOCAL_DROP))?;
    tx.put_sealed(Table::RetireWork, &key(1, LOCAL_DROP), &0u64)?;
    tx.commit()?;
    assert!(scheduled(&store, 0).is_err());
    let tx = store.write()?;
    tx.remove_raw(Table::Settings, PROPOSAL_OWNER_KEY)?;
    tx.remove_raw(Table::RetireWork, &key(1, LOCAL_DROP))?;
    tx.put_raw(Table::RetireWork, &normal, &vec![11; 2 * 1024 * 1024])?;
    tx.commit()?;
    assert!(scheduled(&store, 0).is_err());
    let tx = store.write()?;
    tx.remove_raw(Table::RetireWork, &normal)?;
    let mut huge = normal.clone();
    huge.extend_from_slice(&vec![0; 1024 * 1024]);
    tx.put_sealed(Table::RetireWork, &huge, &0u64)?;
    tx.commit()?;
    assert!(scheduled(&store, 0).is_err());
    let tx = store.write()?;
    tx.remove_raw(Table::RetireWork, &huge)?;
    // A small manifest cannot smuggle a large typed value into this fixed header.
    let mut padded = 0u64.encode_wire()?;
    prost::encoding::encode_varint((101 << 3) | 2, &mut padded);
    prost::encoding::encode_varint(2 * 1024 * 1024, &mut padded);
    padded.extend_from_slice(&vec![11; 2 * 1024 * 1024]);
    super::super::local_value_pages::write(&tx, Table::RetireWork, &normal, &padded)?;
    tx.commit()?;
    assert!(scheduled(&store, 0).is_err());
    Ok(())
}

#[test]
fn scheduling_evaluation_existence_hint_never_authenticates_or_authorizes_its_body() -> Result<()> {
    if isolate("scheduling_evaluation_existence_hint_never_authenticates_or_authorizes_its_body")? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let target = [9; 32];
    let tx = store.write()?;
    tx.put_raw(Table::RetireEvaluation, &target, &vec![11; 2 * 1024 * 1024])?;
    tx.commit()?;
    let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.read()?;
    assert!(has_due(&tx, 0)?);
    drop(tx);
    let work = measurement.finish();
    assert_eq!(work.metadata_value_read_bytes, 0);
    assert_eq!(work.metadata_decrypted_bytes, 0);
    assert_eq!(work.metadata_scan_row_read_count, 0);
    assert_eq!(work.metadata_commit_count, 0);
    let tx = store.write()?;
    tx.put_raw(Table::RetireEvaluation, &target, &[0])?;
    tx.commit()?;
    assert!(scheduled(&store, 0)?);
    let tx = store.write()?;
    assert!(process_due(&tx, DeviceId([5; 32]), 0).is_err());
    assert!(
        tx.range_raw(Table::RetiredVersions, &[], None, 1)?
            .is_empty()
    );
    tx.commit()?;
    assert_eq!(
        store.read()?.get_raw(Table::RetireEvaluation, &target)?,
        Some(vec![0])
    );
    Ok(())
}
