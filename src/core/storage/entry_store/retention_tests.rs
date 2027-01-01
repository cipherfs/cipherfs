// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::storage::metadata_store::MetadataStore;

fn shared_count(store: &MetadataStore) -> Result<u64> {
    let read = store.read()?;
    let table = read
        .native()
        .open_table(crate::core::storage::cas::REF_COUNTS_TABLE)
        .map_err(crate::core::storage::metadata_store::db_error)?;
    let value = table
        .get([7; 32].as_slice())
        .map_err(crate::core::storage::metadata_store::db_error)?;
    Ok(value
        .map(|value| {
            <crate::core::storage::unit_index::UnitRow as crate::core::wire::WireValue>::decode_wire(value.value())
        })
        .transpose()?
        .map_or(0, |r| u64::from(r.reference_count)))
}

#[test]
fn original_retention_acquires_parent_unit_ownership_with_bounded_steps() -> Result<()> {
    const NAME: &str = "core::storage::entry_store::retention_tests::original_retention_acquires_parent_unit_ownership_with_bounded_steps";
    if std::env::var("CIPHERFS_RETENTION_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_RETENTION_CHILD", NAME)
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
    let input = crate::core::storage::own_input::tests::seed(&store, 1025, 0)?;
    {
        let tx = store.write()?;
        let mut source = input.seq.to_be_bytes().to_vec();
        source.extend_from_slice(&input.ordinal.to_be_bytes());
        assert!(crate::core::storage::unpublished::deactivate_original(
            &tx, &source
        )?);
        crate::core::storage::reference_store::set_shared_held(&tx, &input.record.id, false)?;
        let mut row = location(&tx, &input.record.id)?.unwrap();
        row.active = false;
        tx.put_sealed(Table::VersionIndex, &input.record.id.0, &row)?;
        tx.commit()?;
    }
    let original_root = store
        .read()?
        .get_raw(
            Table::Versions,
            &version_key(&input.record.file, &input.record.id),
        )?
        .unwrap();
    let mut progress = retention::fresh(&store.write()?, &input, true, None)?;
    let mut reopened = false;
    let mut rolled_back = false;
    let mut calls = 0;
    let mut maximum_points = 0;
    for pass in 0..4096 {
        let before = progress.clone();
        let effect_step = before.0.phase < retention::RETAIN_REPLACEMENT;
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        retention::advance(&tx, &input, &mut progress, 1)?;
        assert!(progress.0.next_parent_ordinal - before.0.next_parent_ordinal <= 1);
        assert!(progress.0.next_unit_ordinal - before.0.next_unit_ordinal <= 1);
        assert!(!location(&tx, &input.record.id)?.unwrap().active);
        if progress.0.next_unit_ordinal == 17 && !rolled_back {
            drop(tx);
            progress = before;
            rolled_back = true;
        } else {
            tx.put_sealed(Table::Settings, b"retention-test", &progress)?;
            tx.commit()?;
        }
        let work = measure.finish();
        assert!(work.metadata_point_lookup_count <= 32, "{work:?}");
        if effect_step {
            assert!(work.metadata_value_read_bytes <= 16 * 1024, "{work:?}");
            assert!(work.metadata_decrypted_bytes <= 16 * 1024, "{work:?}");
        } else {
            assert!(
                work.metadata_value_read_bytes <= 4 * 1024 * 1024,
                "{work:?}"
            );
            assert!(work.metadata_decrypted_bytes <= 4 * 1024 * 1024, "{work:?}");
        }
        maximum_points = maximum_points.max(work.metadata_point_lookup_count);
        calls += 1;
        assert_eq!(
            crate::core::storage::reference_store::count(&store.read()?)?,
            progress.0.next_unit_ordinal
        );
        assert_eq!(shared_count(&store)?, progress.0.next_unit_ordinal);
        if pass == 33 {
            drop(store);
            store = MetadataStore::open(root.path().join("metadata.redb"))?;
            store.unlock(&[7; 32], false)?;
            let saved = store
                .read()?
                .get_sealed_bounded::<retention::Progress>(
                    Table::Settings,
                    b"retention-test",
                    retention::MAX_BYTES + 128,
                )?
                .unwrap();
            assert_eq!(saved.0, progress.0);
            progress = saved;
            assert_eq!(
                store
                    .read()?
                    .get_raw(
                        Table::Versions,
                        &version_key(&input.record.file, &input.record.id)
                    )?
                    .unwrap(),
                original_root
            );
            reopened = true;
        }
        if progress.0.phase == retention::RETAIN_READY {
            break;
        }
        assert!(pass < 4095);
    }
    assert!(reopened && rolled_back);
    assert!(calls > 1025);
    assert_eq!(progress.0.next_unit_ordinal, 1025);
    let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.write()?;
    let ready = retention::finish(&tx, input.clone(), &progress)?;
    let (_, _, selected, was_active) = ready.into_parts();
    assert!(selected && !was_active);
    tx.commit()?;
    let work = measure.finish();
    assert!(work.metadata_point_lookup_count <= 32, "{work:?}");
    assert!(
        location(&store.read()?, &input.record.id)?
            .unwrap()
            .shared_references_held
    );
    assert_eq!(store.read()?.version(&input.record.id)?.unwrap(), input);
    assert_eq!(shared_count(&store)?, 1025);
    let active_root = store
        .read()?
        .get_raw(
            Table::Versions,
            &version_key(&input.record.file, &input.record.id),
        )?
        .unwrap();
    for selected in [false, true] {
        let mut alias = retention::fresh(&store.write()?, &input, selected, None)?;
        assert!(alias.0.was_active);
        while alias.0.phase != retention::RETAIN_READY {
            let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let tx = store.write()?;
            retention::advance(&tx, &input, &mut alias, 1)?;
            tx.commit()?;
            assert!(measure.finish().metadata_point_lookup_count <= 32);
        }
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        let (_, _, accepted, was_active) =
            retention::finish(&tx, input.clone(), &alias)?.into_parts();
        assert_eq!(accepted, selected);
        assert!(was_active);
        tx.commit()?;
        assert!(measure.finish().metadata_point_lookup_count <= 32);
        assert_eq!(shared_count(&store)?, 1025);
        assert_eq!(
            crate::core::storage::reference_store::count(&store.read()?)?,
            1025
        );
        assert_eq!(
            store
                .read()?
                .get_raw(
                    Table::Versions,
                    &version_key(&input.record.file, &input.record.id)
                )?
                .unwrap(),
            active_root
        );
    }
    println!("retention calls={calls} maximum_point_lookup_count={maximum_points}");
    Ok(())
}

#[test]
fn original_retention_streams_missing_header_parent_edges_and_retirement_counts() -> Result<()> {
    const NAME: &str = "core::storage::entry_store::retention_tests::original_retention_streams_missing_header_parent_edges_and_retirement_counts";
    if std::env::var("CIPHERFS_RETENTION_PARENT_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_RETENTION_PARENT_CHILD", NAME)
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
    use crate::core::index::{
        RetireReason, RetirementId, VersionBody, VersionRecord, retirement::Retirement,
    };
    let root = tempfile::tempdir()?;
    let path = root.path().join("parents.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let own = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
    let input = |record: VersionRecord, seq| -> Result<StoredVersion> {
        Ok(StoredVersion {
            original_record_body: crate::core::index::encode_record_body(
                &IndexRecord::Version(record.clone()),
                own,
            )?,
            record,
            device: own,
            seq,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: seq,
        })
    };
    let mut parents = Vec::new();
    let tx = store.write()?;
    for seq in 1..=53 {
        let parent = input(
            VersionRecord::new(
                FileId([44; 16]),
                vec![],
                format!("parent-{seq}"),
                VersionBody::FileTombstone,
            )?,
            seq,
        )?;
        tx.put_version(&parent)?;
        parents.push(parent.record.id);
    }
    let child = input(
        VersionRecord::new(
            FileId([45; 16]),
            parents.clone(),
            "child".into(),
            VersionBody::FileTombstone,
        )?,
        200,
    )?;
    for ordinal in 1..=3u8 {
        let proposal = Retirement {
            id: RetirementId([ordinal; 32]),
            targets: vec![child.record.id],
            reason: RetireReason::Explicit,
            pending_since_ms: 10,
            grace_ms: (1 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: own,
            seq: 200 + u64::from(ordinal),
            time_ms: 10,
        };
        crate::core::storage::retirement_work::register(&tx, &proposal)?;
        tx.put_sealed(Table::Retirements, &proposal.id.0, &proposal)?;
    }
    tx.commit()?;
    let mut key = crate::core::storage::metadata_store::segment_key(&own, child.seq).to_vec();
    key.extend_from_slice(&child.ordinal.to_be_bytes());
    let mut count = crate::core::storage::version_children::counting::fresh(child.record.id, key)?;
    crate::core::storage::version_children::counting::advance(&store.write()?, &mut count, 57)?;
    assert!(count.0.complete);
    let mut progress = retention::fresh(&store.write()?, &child, true, Some(&count))?;
    let mut rolled_back = false;
    let mut reopened = false;
    for pass in 0..128 {
        let before = progress.clone();
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        retention::advance(&tx, &child, &mut progress, 57)?;
        assert!(location(&tx, &child.record.id)?.is_none());
        assert!(progress.0.next_parent_ordinal - before.0.next_parent_ordinal <= 1);
        if progress.0.next_parent_ordinal == 17 && !rolled_back {
            drop(tx);
            progress = before;
            rolled_back = true;
        } else {
            tx.put_sealed(Table::Settings, b"parent-retention-test", &progress)?;
            tx.commit()?;
        }
        let work = measure.finish();
        assert!(work.metadata_point_lookup_count <= 32, "{work:?}");
        assert!(work.metadata_scan_row_read_count <= 1, "{work:?}");
        if pass == 33 {
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            let saved = store
                .read()?
                .get_sealed_bounded::<retention::Progress>(
                    Table::Settings,
                    b"parent-retention-test",
                    retention::MAX_BYTES + 128,
                )?
                .unwrap();
            assert_eq!(saved.0, progress.0);
            progress = saved;
            reopened = true;
        }
        if progress.0.phase == retention::RETAIN_READY {
            break;
        }
        assert!(pass < 127);
    }
    assert!(rolled_back && reopened);
    assert_eq!(progress.0.retirement_source_count, 3);
    let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.write()?;
    retention::finish(&tx, child.clone(), &progress)?.into_parts();
    tx.commit()?;
    assert!(measure.finish().metadata_point_lookup_count <= 32);
    let read = store.read()?;
    let row = location(&read, &child.record.id)?.unwrap();
    assert!(row.active);
    assert_eq!(row.retirement_source_count, 3);
    for parent in parents {
        assert_eq!(location(&read, &parent)?.unwrap().children_count, 1);
    }
    assert_eq!(read.version(&child.record.id)?.unwrap(), child);
    Ok(())
}
