// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::storage::metadata_store::MetadataStore;

#[test]
fn original_value_replacement_bounds_each_step_and_recovers_root_switch() -> Result<()> {
    const NAME: &str = "core::storage::local_value_pages::replacement_tests::original_value_replacement_bounds_each_step_and_recovers_root_switch";
    if std::env::var("CIPHERFS_VALUE_REPLACE_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_VALUE_REPLACE_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let old = vec![17; 17 * 1024 * 1024];
    let new = vec![29; 17 * 1024 * 1024 + 3];
    {
        let tx = store.write()?;
        write(&tx, Table::Versions, b"replace-test", &old)?;
        tx.commit()?;
    }
    let original_root = store
        .read()?
        .get_raw(Table::Versions, b"replace-test")?
        .unwrap();
    let mut p = replacement::fresh(b"replace-test", Some(&new))?;
    let mut aborted_page = false;
    let mut aborted_switch = false;
    let mut reopened = false;
    let mut calls = 0;
    for pass in 0..256 {
        let before = p.clone();
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        let (used, changed) =
            replacement::advance(&tx, Some(&new), &mut p, 4 * LOCAL_VALUE_PAGE_BYTES)?;
        assert!(changed);
        assert!(used <= 4 * LOCAL_VALUE_PAGE_BYTES);
        if before.0.phase == replacement::REPLACE_NEW_PAGES
            && p.0.next_page > before.0.next_page
            && !aborted_page
        {
            drop(tx);
            p = before;
            aborted_page = true;
        } else if before.0.phase == replacement::REPLACE_SWITCH
            && p.0.phase >= replacement::REPLACE_CLEANUP
            && !aborted_switch
        {
            drop(tx);
            p = before;
            aborted_switch = true;
        } else {
            tx.put_sealed(Table::Settings, b"replacement-test", &p)?;
            tx.commit()?;
        }
        let work = measure.finish();
        assert!(
            work.metadata_value_read_bytes <= 4 * LOCAL_VALUE_PAGE_BYTES as u64,
            "{work:?}"
        );
        assert!(
            work.metadata_decrypted_bytes <= 4 * LOCAL_VALUE_PAGE_BYTES as u64,
            "{work:?}"
        );
        assert!(
            work.metadata_max_value_read_bytes <= (LOCAL_VALUE_PAGE_BYTES + 128) as u64,
            "{work:?}"
        );
        calls += 1;
        if p.0.phase < replacement::REPLACE_CLEANUP {
            assert_eq!(
                store
                    .read()?
                    .get_raw(Table::Versions, b"replace-test")?
                    .unwrap(),
                original_root
            );
        }
        if p.0.phase == replacement::REPLACE_CLEANUP && !reopened {
            drop(store);
            store = MetadataStore::open(root.path().join("metadata.redb"))?;
            store.unlock(&[7; 32], false)?;
            let saved = store
                .read()?
                .get_sealed_bounded::<replacement::Progress>(
                    Table::Settings,
                    b"replacement-test",
                    replacement::MAX_BYTES + 128,
                )?
                .unwrap();
            assert_eq!(saved.0, p.0);
            p = saved;
            let read = store.read()?;
            let raw = read.get_raw(Table::Versions, b"replace-test")?.unwrap();
            assert_eq!(
                read_bounded(
                    &read,
                    Table::Versions,
                    b"replace-test",
                    &raw,
                    MAX_COPY_BYTES_FOR_TEST
                )?
                .as_slice(),
                new
            );
            reopened = true;
        }
        if p.0.phase == replacement::REPLACE_COMPLETE {
            break;
        }
        assert!(pass < 255);
    }
    assert!(aborted_page && aborted_switch && reopened);
    replacement::verify_complete(&store.write()?, Some(&new), &p)?;
    assert_eq!(
        store.read()?.row_count(Table::LocalValuePages)?,
        new.len().div_ceil(LOCAL_VALUE_PAGE_BYTES) as u64
    );
    let same_root = store
        .read()?
        .get_raw(Table::Versions, b"replace-test")?
        .unwrap();
    for value in [
        Some(new.as_slice()),
        Some(b"small".as_slice()),
        None,
        Some(b"recreated".as_slice()),
    ] {
        let mut cursor = replacement::fresh(b"replace-test", value)?;
        for pass in 0..256 {
            let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let tx = store.write()?;
            let (used, changed) =
                replacement::advance(&tx, value, &mut cursor, 4 * LOCAL_VALUE_PAGE_BYTES)?;
            assert!(changed && used <= 4 * LOCAL_VALUE_PAGE_BYTES);
            tx.commit()?;
            let work = measure.finish();
            assert!(
                work.metadata_value_read_bytes <= 4 * LOCAL_VALUE_PAGE_BYTES as u64,
                "{work:?}"
            );
            assert!(
                work.metadata_decrypted_bytes <= 4 * LOCAL_VALUE_PAGE_BYTES as u64,
                "{work:?}"
            );
            if cursor.0.phase == replacement::REPLACE_COMPLETE {
                break;
            }
            assert!(pass < 255);
        }
        replacement::verify_complete(&store.write()?, value, &cursor)?;
        if cursor.0.unchanged {
            assert_eq!(
                store
                    .read()?
                    .get_raw(Table::Versions, b"replace-test")?
                    .unwrap(),
                same_root
            );
        }
        if value.is_none_or(|v| v.len() <= ORIGINAL_INLINE_MAX_BYTES) {
            assert_eq!(store.read()?.row_count(Table::LocalValuePages)?, 0);
        }
    }
    println!(
        "replacement calls={calls} aborted_page={aborted_page} aborted_switch={aborted_switch} reopened={reopened}"
    );
    Ok(())
}

const MAX_COPY_BYTES_FOR_TEST: usize = 32 * 1024 * 1024;

#[test]
fn replacement_progress_is_replay_stable_across_independent_resealing() -> Result<()> {
    const NAME: &str = "core::storage::local_value_pages::replacement_tests::replacement_progress_is_replay_stable_across_independent_resealing";
    if std::env::var("CIPHERFS_VALUE_REPLACE_REPLAY_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_VALUE_REPLACE_REPLAY_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut left = MetadataStore::create(root.path().join("left.redb"))?;
    let mut right = MetadataStore::create(root.path().join("right.redb"))?;
    left.unlock(&[7; 32], false)?;
    right.unlock(&[7; 32], false)?;
    let old = vec![11; LOCAL_VALUE_PAGE_BYTES + 17];
    let new = vec![23; 2 * LOCAL_VALUE_PAGE_BYTES + 31];
    for store in [&left, &right] {
        let tx = store.write()?;
        write(&tx, Table::Versions, b"replay-test", &old)?;
        tx.commit()?;
    }
    assert_ne!(
        left.read()?.get_raw(Table::Versions, b"replay-test")?,
        right.read()?.get_raw(Table::Versions, b"replay-test")?
    );
    let mut actual = replacement::fresh(b"replay-test", Some(&new))?;
    let mut expected = actual.clone();
    for pass in 0..64 {
        for (store, p) in [(&left, &mut actual), (&right, &mut expected)] {
            let tx = store.write()?;
            let (_, changed) =
                replacement::advance(&tx, Some(&new), p, 4 * LOCAL_VALUE_PAGE_BYTES)?;
            assert!(changed);
            tx.commit()?;
        }
        assert_eq!(actual.encode_wire()?, expected.encode_wire()?);
        if actual.0.phase == replacement::REPLACE_COMPLETE {
            break;
        }
        assert!(pass < 63);
    }
    replacement::verify_complete(&left.write()?, Some(&new), &actual)?;
    replacement::verify_complete(&right.write()?, Some(&new), &expected)?;
    assert_ne!(
        left.read()?.get_raw(Table::Versions, b"replay-test")?,
        right.read()?.get_raw(Table::Versions, b"replay-test")?
    );
    Ok(())
}
