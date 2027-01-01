// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::storage::metadata_store::MetadataStore;

#[test]
fn ordinal_cursor_distinguishes_zero_from_absence_and_rejects_bad_lengths() -> Result<()> {
    assert_eq!(ordinal(None)?, None);
    assert_eq!(ordinal(Some(&[0, 0, 0, 0]))?, Some(0));
    assert_eq!(ordinal(Some(&[0, 0, 1, 0]))?, Some(256));
    assert!(ordinal(Some(&[])).is_err());
    assert!(ordinal(Some(&[0, 0, 0])).is_err());
    Ok(())
}

#[test]
fn own_activation_pages_large_opaque_carrier_and_rolls_back_complete_protection() -> Result<()> {
    const NAME: &str = "core::storage::unpublished::activation::tests::own_activation_pages_large_opaque_carrier_and_rolls_back_complete_protection";
    if std::env::var("CIPHERFS_OWN_ACTIVATION_CHILD").as_deref() != Ok(NAME) {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_OWN_ACTIVATION_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let path = root.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let version = crate::core::storage::own_input::tests::seed(&store, 3, 17 * 1024 * 1024)?;
    let own = version.device;
    let seq = version.seq;
    let position = source_key(seq, version.ordinal);
    {
        let tx = store.write()?;
        assert!(deactivate_original(&tx, &position)?);
        let mut row = entry_store::location(&tx, &version.record.id)?.unwrap();
        assert_eq!(row.unpublished_source_count, 1);
        row.unpublished_source_count = 0;
        tx.put_sealed(Table::VersionIndex, &version.record.id.0, &row)?;
        tx.commit()?;
    }
    let original_root = store
        .read()?
        .get_raw_bounded(
            Table::UnpublishedVersions,
            &position,
            pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        .unwrap();
    let mut p = fresh(&store.write()?, own, seq)?;
    let mut rolled_back = false;
    let mut reopened = false;
    let mut max_read_bytes = 0;
    let mut max_decrypted_bytes = 0;
    let mut calls = 0;
    for pass in 0..4096 {
        let before = p.clone();
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        let (used, changed) = advance(&tx, own, seq, &mut p, 4 * pages::LOCAL_VALUE_PAGE_BYTES)?;
        assert!(
            changed,
            "pass={pass} used={used} processed={} current={} input={:?}",
            p.0.processed_source_count,
            p.0.current_source.len(),
            p.0.input.as_ref().map(|v| (
                v.input_version.as_ref().map(|s| s.phase),
                v.input_bytes
                    .as_ref()
                    .map(|s| (s.next_page, s.page_count, s.complete)),
                v.input_scan
                    .as_ref()
                    .map(|s| (s.parent_ordinal, s.unit_ordinal, s.complete))
            ))
        );
        assert!(used <= 4 * pages::LOCAL_VALUE_PAGE_BYTES);
        if !rolled_back && p.0.processed_source_count > before.0.processed_source_count {
            assert!(read_source_state(&tx, &position)?.protected);
            assert_eq!(
                entry_store::location(&tx, &version.record.id)?
                    .unwrap()
                    .unpublished_source_count,
                1
            );
            drop(tx);
            p = before;
            rolled_back = true;
            assert!(!read_source_state(&store.read()?, &position)?.protected);
            assert_eq!(
                entry_store::location(&store.read()?, &version.record.id)?
                    .unwrap()
                    .unpublished_source_count,
                0
            );
        } else {
            tx.put_sealed(Table::Settings, b"activation-test", &p)?;
            tx.commit()?;
        }
        let work = measure.finish();
        assert!(work.metadata_max_value_read_bytes <= (pages::LOCAL_VALUE_PAGE_BYTES + 128) as u64);
        assert!(work.metadata_value_read_bytes <= 5 * pages::LOCAL_VALUE_PAGE_BYTES as u64);
        assert!(work.metadata_decrypted_bytes <= 5 * pages::LOCAL_VALUE_PAGE_BYTES as u64);
        max_read_bytes = max_read_bytes.max(work.metadata_value_read_bytes);
        max_decrypted_bytes = max_decrypted_bytes.max(work.metadata_decrypted_bytes);
        calls += 1;
        if pass == 2 {
            assert_eq!(p.0.current_source, position);
            assert!(
                !p.0.input
                    .as_ref()
                    .unwrap()
                    .input_bytes
                    .as_ref()
                    .unwrap()
                    .complete
            );
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            let saved: Progress = store
                .read()?
                .get_sealed_bounded(Table::Settings, b"activation-test", MAX_BYTES)?
                .unwrap();
            assert_eq!(saved.0, p.0);
            p = saved;
            reopened = true;
        }
        if p.0.complete {
            break;
        }
        assert!(pass < 4095);
    }
    assert!(rolled_back);
    assert!(reopened);
    assert!(p.0.complete);
    assert!(calls >= 5);
    assert_eq!(
        store
            .read()?
            .get_raw_bounded(
                Table::UnpublishedVersions,
                &position,
                pages::LOCAL_VALUE_PAGE_BYTES + 128
            )?
            .unwrap(),
        original_root
    );
    assert!(protects(&store.read()?, own, &version.record.id, 1)?);
    println!(
        "own_activation calls={calls} max_read_bytes={max_read_bytes} max_decrypted_bytes={max_decrypted_bytes}"
    );
    Ok(())
}
