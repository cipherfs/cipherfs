// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::{VersionId, VersionRecord};
use crate::core::storage::checkpoint_input as input_work;
use crate::core::storage::checkpoint_merge as originals;
use crate::core::storage::local_value_pages as pages;
use crate::core::wire::metadata_generated as pb;

#[test]
#[ignore = "Stage B: native checkpoint original paging and replay"]
fn merged_originals_preserve_large_signed_carriers_in_bounded_physical_pages() -> Result<()> {
    const NAME: &str = "core::vault::checkpoint_publication::importer::shadow::source_tests::merged_originals_preserve_large_signed_carriers_in_bounded_physical_pages";
    if std::env::var("CIPHERFS_MERGED_PAGES_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                NAME,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_MERGED_PAGES_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut vault = Vault::create(root.path(), "pw")?;
    vault.write_file("source", b"original bytes survive paging")?;
    let old = vault.head("source")?.version;
    let version = {
        let inner = vault.lock_inner()?;
        inner.db.read()?.version(&old)?.unwrap()
    };
    let record = VersionRecord::new_with_identity(
        version.record.file,
        vec![old],
        version.record.path.clone(),
        version.record.body.clone(),
        version.record.identity.clone(),
    )?;
    let mut body = record.original_body().body().to_vec();
    let padding = 17 * 1024 * 1024;
    prost::encoding::encode_varint(101 << 3 | 2, &mut body);
    prost::encoding::encode_varint(padding as u64, &mut body);
    body.resize(body.len() + padding, 11);
    let id = VersionId(blake3::derive_key(
        crate::core::format::labels::VERSION_ID,
        &body,
    ));
    let record = VersionRecord::from_original_with_file(
        id,
        crate::core::wire::HashedBytes::new(body),
        crate::core::wire::VersionFile::Local(record.file),
        &crate::core::index::manifest::NoPages,
    )?;
    vault
        .lock_inner()?
        .commit_with_time(vec![IndexRecord::Version(record)], None)?;
    let inner = vault.lock_inner()?;
    let version = inner.db.read()?.retained_version(&id)?.unwrap();
    let tx = inner.db.write()?;
    originals::initialize(&tx)?;
    let source = SegmentRef {
        device: version.device,
        seq: version.seq,
        hash: tx.segment_hash(&version.device, version.seq)?.unwrap(),
    };
    let item = originals::Original {
        source,
        ordinal: version.ordinal,
        epoch: version.epoch,
        time_ms: version.time_ms,
        record_body: version.original_record_body.clone(),
        eligible: true,
    };
    let key = item.key();
    assert!(originals::insert(
        &tx,
        &item,
        &mut originals::Progress::fresh(),
        40 * 1024 * 1024
    )?);
    tx.commit()?;
    // Model the next private baseline: pages survive its raw copy, while the
    // optional union root is reconstructed from authenticated retained inputs.
    let frames = |tx: &crate::core::storage::metadata_store::ReadTx<'_>| {
        let mut hashes = std::collections::BTreeMap::new();
        tx.visit_raw(Table::LocalValuePages, &[], None, |key, value| {
            hashes.insert(key.to_vec(), *blake3::hash(value).as_bytes());
            Ok(())
        })?;
        Ok::<_, crate::core::Error>(hashes)
    };
    let frozen_pages = frames(&inner.db.read()?)?;
    let tx = inner.db.write()?;
    tx.delete_raw(Table::CheckpointMergedOriginals, &key)?;
    assert!(originals::insert(
        &tx,
        &item,
        &mut originals::Progress::fresh(),
        40 * 1024 * 1024
    )?);
    tx.commit()?;
    assert_eq!(frames(&inner.db.read()?)?, frozen_pages);
    let tx = inner.db.read()?;
    let table = tx
        .native()
        .open_table(originals::ORIGINALS)
        .map_err(db_error)?;
    let row = table
        .get(Table::CheckpointMergedOriginals.storage_key(&key).as_ref())
        .map_err(db_error)?
        .unwrap();
    assert!(
        row.value().len() <= 1024 * 1024 + 128,
        "merged physical root bytes={}",
        row.value().len()
    );
    let original_root = row.value().to_vec();
    let cost = originals::read_cost(&tx, &key, &original_root)?;
    assert!(cost >= padding && cost <= padding + 64 * 1024);
    assert!(Table::ALL.contains(&Table::EntrySources));
    assert!(!Table::ALL.contains(&Table::CheckpointMergedOriginals));
    let stored = originals::original(&tx, source.device, source.seq, version.ordinal)?;
    assert_eq!(stored.record_body, version.original_record_body);
    assert_eq!(stored.source, source);
    assert_eq!(
        stored.record(
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(&tx)
        )?,
        IndexRecord::Version(version.record)
    );
    drop(row);
    drop(table);
    drop(tx);
    drop(inner);
    let mut scan = pb::LocalValueScan::default();
    let mut aborted = false;
    let mut reopened = false;
    let mut calls = 0;
    const CURSOR: &[u8] = b"merged-source-test/v1";
    for _ in 0..64 {
        calls += 1;
        let before = scan.clone();
        let inner = vault.lock_inner()?;
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = inner.db.write()?;
        let maximum = 4 * pages::LOCAL_VALUE_PAGE_BYTES;
        let mut budget = pages::ByteBudget::limited(maximum);
        let mut reader = pages::SourceReader::open_activation_scan(
            &tx,
            Table::CheckpointMergedOriginals,
            &key,
            &scan.source_fingerprint,
            &mut budget,
        )?
        .unwrap();
        reader.advance_raw(&mut scan, |_, _| Ok(()))?;
        drop(reader);
        assert!(budget.used_from(maximum) <= maximum);
        assert!(scan.next_page > before.next_page);
        if !aborted {
            tx.put_sealed(Table::Settings, CURSOR, &scan)?;
            drop(tx);
            scan = before;
            aborted = true;
            assert!(
                inner
                    .db
                    .read()?
                    .get_sealed::<pb::LocalValueScan>(Table::Settings, CURSOR)?
                    .is_none()
            );
        } else {
            tx.put_sealed(Table::Settings, CURSOR, &scan)?;
            tx.commit()?;
        }
        let work = measurement.finish();
        assert!(work.metadata_value_read_bytes <= maximum as u64, "{work:?}");
        assert!(work.metadata_decrypted_bytes <= maximum as u64, "{work:?}");
        assert!(
            work.metadata_max_value_read_bytes <= (pages::LOCAL_VALUE_PAGE_BYTES + 128) as u64,
            "{work:?}"
        );
        drop(inner);
        if !reopened && scan.next_page >= 6 && !scan.complete {
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            assert_eq!(
                tx.get_sealed::<pb::LocalValueScan>(Table::Settings, CURSOR)?
                    .unwrap(),
                scan
            );
            assert_eq!(
                tx.get_raw(Table::CheckpointMergedOriginals, &key)?.unwrap(),
                original_root
            );
            reopened = true;
        }
        if scan.complete {
            break;
        }
    }
    assert!(scan.complete && scan.next_page >= 18 && aborted && reopened);
    assert!(calls >= 7);
    assert_eq!(vault.read_file("source")?, b"original bytes survive paging");
    let mut input = input_work::fresh(&key, source)?;
    {
        let before = input.encode_wire()?;
        let inner = vault.lock_inner()?;
        let (_, changed) = input_work::advance(&inner.db.read()?, &mut input, 1280)?;
        assert!(!changed);
        assert_eq!(input.encode_wire()?, before);
    }
    let mut input_aborted = false;
    let mut input_reopened = false;
    let mut partial_hash = false;
    const INPUT_CURSOR: &[u8] = b"merged-input-test/v1";
    for round in 0..256 {
        let before = input.clone();
        let inner = vault.lock_inner()?;
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = inner.db.write()?;
        let maximum = 4 * pages::LOCAL_VALUE_PAGE_BYTES;
        let (used, changed) = input_work::advance(&tx, &mut input, maximum - 16 * 1024)?;
        assert!(changed, "round={round} phase={}", input.0.phase);
        assert!(used <= maximum - 16 * 1024);
        partial_hash |= input.0.phase
            == pb::LocalCheckpointOriginalInputPhase::AuthenticationAndIdentity as i32
            && input
                .0
                .source
                .as_ref()
                .is_some_and(|raw| raw.next_page > 0 && !raw.complete);
        if !input_aborted && partial_hash {
            tx.put_sealed(Table::Settings, INPUT_CURSOR, &input)?;
            drop(tx);
            input = before.clone();
            assert_eq!(
                inner
                    .db
                    .read()?
                    .get_sealed::<input_work::Progress>(Table::Settings, INPUT_CURSOR)?
                    .unwrap()
                    .encode_wire()?,
                before.encode_wire()?
            );
            input_aborted = true;
        } else {
            tx.put_sealed(Table::Settings, INPUT_CURSOR, &input)?;
            tx.commit()?;
        }
        let work = measure.finish();
        assert!(work.metadata_value_read_bytes <= maximum as u64, "{work:?}");
        assert!(work.metadata_decrypted_bytes <= maximum as u64, "{work:?}");
        assert!(
            work.metadata_max_value_read_bytes <= (pages::LOCAL_VALUE_PAGE_BYTES + 128) as u64,
            "{work:?}"
        );
        drop(inner);
        if !input_reopened
            && input.0.phase
                == pb::LocalCheckpointOriginalInputPhase::AuthenticationAndIdentity as i32
            && input
                .0
                .source
                .as_ref()
                .is_some_and(|raw| raw.next_page >= 3)
        {
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
            let inner = vault.lock_inner()?;
            assert_eq!(
                inner
                    .db
                    .read()?
                    .get_sealed::<input_work::Progress>(Table::Settings, INPUT_CURSOR)?
                    .unwrap()
                    .encode_wire()?,
                input.encode_wire()?
            );
            input_reopened = true;
        }
        if input.0.phase == pb::LocalCheckpointOriginalInputPhase::Complete as i32 {
            break;
        }
        assert!(round < 255);
    }
    assert!(
        input_aborted
            && input_reopened
            && partial_hash
            && input.0.phase == pb::LocalCheckpointOriginalInputPhase::Complete as i32
    );
    assert_eq!(input.version_id()?, Some(id));
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        input_work::check_context(&tx, &input, source)?;
        let original = originals::original(&tx, source.device, source.seq, version.ordinal)?;
        input.verify_loaded(
            &original,
            &crate::core::storage::manifest_pages::TxPages(&tx),
        )?;
    }
    vault.fsck(true)?;
    Ok(())
}
