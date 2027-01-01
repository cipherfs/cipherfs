// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::{
    ContentBody, IndexRecord, KeyEpoch, Segment, SubtreeId, UnitRef, VaultId, VersionBody,
    VersionRecord,
};
use crate::core::storage::{
    entry_store, local_value_pages as pages,
    metadata_store::{MetadataStore, StoredVersion},
    unpublished,
};
use crate::core::wire::HashedBytes;
use prost::Message;

fn own_device() -> DeviceId {
    crate::core::crypto::DeviceKey::from_seed(&[5; 32])
        .unwrap()
        .device_id()
}
const SEQUENCE: u64 = 7;

fn source_key() -> Vec<u8> {
    let mut key = SEQUENCE.to_be_bytes().to_vec();
    key.extend_from_slice(&0u32.to_be_bytes());
    key
}
fn reverse_key(id: &VersionId) -> Vec<u8> {
    let mut key = id.0.to_vec();
    key.extend_from_slice(&source_key());
    key
}
fn isolate(name: &str) -> Result<bool> {
    if std::env::var("CIPHERFS_OWN_SOURCE_CHILD").as_deref() == Ok(name) {
        return Ok(false);
    }
    let path = format!("core::storage::own_input::tests::{name}");
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", &path, "--nocapture", "--test-threads=1"])
        .env("CIPHERFS_OWN_SOURCE_CHILD", name)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("{stdout}");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("1 passed; 0 failed"));
    Ok(true)
}
pub(in crate::core::storage) fn seed(
    store: &MetadataStore,
    unit_count: usize,
    padding_bytes: usize,
) -> Result<StoredVersion> {
    let mut record = VersionRecord::new(
        crate::core::index::FileId([8; 16]),
        vec![VersionId([21; 32]), VersionId([22; 32])],
        "own-input".into(),
        VersionBody::Content(ContentBody {
            size: unit_count as u64,
            mtime_ns: 0,
            executable: false,
            is_symlink: false,
            subtree: SubtreeId::ROOT,
            content_type: "application/octet-stream".into(),
            attributes: vec![],
            units: vec![
                UnitRef {
                    id: [7; 32],
                    plain_len: 1
                };
                unit_count
            ],
        }),
    )?;
    if padding_bytes != 0 {
        let mut body_bytes = record.original_body().body().to_vec();
        prost::encoding::encode_varint(101 << 3 | 2, &mut body_bytes);
        prost::encoding::encode_varint(padding_bytes as u64, &mut body_bytes);
        body_bytes.resize(body_bytes.len() + padding_bytes, 11);
        let padded_body = HashedBytes::new(body_bytes);
        let padded_id = VersionId(blake3::derive_key(
            crate::core::format::labels::VERSION_ID,
            padded_body.body(),
        ));
        record = VersionRecord::from_original_with_file(
            padded_id,
            padded_body,
            crate::core::wire::VersionFile::Local(record.file),
            &record.manifest_pages()?,
        )?;
    }
    let canonical = crate::core::index::encode_record_body(
        &IndexRecord::Version(record.clone()),
        own_device(),
    )?;
    let own = StoredVersion {
        record,
        original_record_body: canonical.clone(),
        device: own_device(),
        seq: SEQUENCE,
        ordinal: 0,
        epoch: KeyEpoch([0; 32]),
        time_ms: 17,
    };
    let tx = store.write()?;
    tx.put_version(&StoredVersion {
        seq: 1,
        original_record_body: canonical,
        ..own.clone()
    })?;
    tx.put_plain(Table::Unpublished, &SEQUENCE.to_be_bytes(), &())?;
    tx.put_plain(
        Table::SegVersions,
        &crate::core::storage::metadata_store::segment_key(&own_device(), SEQUENCE),
        &vec![own.record.id],
    )?;
    unpublished::record_segment(
        &tx,
        own_device(),
        &Segment {
            causality: Default::default(),
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            vault_id: VaultId([3; 16]),
            device: own_device(),
            seq: SEQUENCE,
            prev: None,
            epoch: KeyEpoch([0; 32]),
            time_ms: 17,
            batch: None,
            records: vec![IndexRecord::Version(own.record.clone())],
            record_commits: Vec::new(),
            record_bodies: vec![own.original_record_body.clone()],
        },
    )?;
    unpublished::activate(&tx, own_device(), SEQUENCE)?;
    assert!(unpublished::protects(&tx, own_device(), &own.record.id, 1)?);
    tx.commit()?;
    Ok(own)
}
#[test]
fn forged_unpublished_protection_marker_must_match_its_original_owner() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mut store = MetadataStore::create(directory.path().join("own-marker.redb"))?;
    store.unlock(&[9; 32], false)?;
    let own = seed(&store, 1, 0)?;
    let false_owner = VersionId([88; 32]);
    let tx = store.write()?;
    assert_eq!(
        tx.get_raw(Table::UnpublishedProtection, &reverse_key(&own.record.id))?,
        Some(Vec::new())
    );
    tx.put_raw(
        Table::UnpublishedProtection,
        &reverse_key(&false_owner),
        &[],
    )?;
    assert!(unpublished::protects(&tx, own_device(), &false_owner, 1).is_err());
    assert!(unpublished::protects(&tx, own_device(), &own.record.id, 1)?);
    Ok(())
}

fn fresh() -> pb::LocalRetirementUnpublishedScan {
    pb::LocalRetirementUnpublishedScan {
        source_count: 1,
        ..Default::default()
    }
}
fn step(
    store: &MetadataStore,
    id: &VersionId,
    cursor: &mut pb::LocalRetirementUnpublishedScan,
) -> Result<bool> {
    step_with_caller(store, id, cursor, false)
}
fn step_with_caller(
    store: &MetadataStore,
    id: &VersionId,
    cursor: &mut pb::LocalRetirementUnpublishedScan,
    preload: bool,
) -> Result<bool> {
    let before = cursor.clone();
    let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.write()?;
    let mut budget = pages::ByteBudget::default();
    if preload {
        for _ in 0..3 {
            assert!(
                pages::SourceReader::open_scan(
                    &tx,
                    Table::Settings,
                    b"caller-root",
                    &[],
                    &mut budget
                )?
                .is_some()
            );
        }
    }
    let result = unpublished::advance_protection_bounded(
        &tx,
        own_device(),
        id,
        cursor,
        &mut 1024,
        &mut 1023,
        &mut budget,
    );
    if result.is_err() {
        assert_eq!(
            *cursor, before,
            "Handled own-source errors must not publish either cursor"
        );
    } else {
        unpublished::validate_scan(cursor)?;
        let encoded = cursor.encode_to_vec();
        assert!(
            encoded.len() < 32768,
            "Own scratch must contain bounded positions"
        );
        tx.put_sealed(Table::Settings, b"own-cursor", &encoded)?;
    }
    tx.commit()?;
    let work = measurement.finish();
    assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
    assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
    result
}
fn saved(store: &MetadataStore) -> Result<pb::LocalRetirementUnpublishedScan> {
    let encoded: Vec<u8> = store
        .read()?
        .get_sealed(Table::Settings, b"own-cursor")?
        .ok_or_else(|| Error::Corrupted("Missing saved own cursor".into()))?;
    crate::core::wire::decode_message(&encoded)
}

#[test]
fn own_sources_make_progress_with_caller_roots_and_fragmented_wrapper_metadata() -> Result<()> {
    if isolate("own_sources_make_progress_with_caller_roots_and_fragmented_wrapper_metadata")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let own = seed(&store, 1, 9 * 1024 * 1024)?;
    let tx = store.write()?;
    tx.put_sealed(Table::Settings, b"caller-root", &vec![3u8; 900 * 1024])?;
    tx.commit()?;
    let mut cursor = fresh();
    let mut complete = false;
    for pass in 0..64 {
        if pass > 0 {
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            assert_eq!(saved(&store)?, cursor);
        }
        if step_with_caller(&store, &own.record.id, &mut cursor, true)? {
            complete = true;
            break;
        }
    }
    assert!(
        complete,
        "A large own source must advance even after other source roots consume the allowance"
    );
    assert_eq!(cursor.processed_source_count, 1);
    Ok(())
}

#[test]
fn own_sources_reopen_genuine_units_and_preserve_faulted_pair_atomically() -> Result<()> {
    if isolate("own_sources_reopen_genuine_units_and_preserve_faulted_pair_atomically")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let own = seed(&store, 4097, 0)?;
    let id = own.record.id;
    let mut cursor = fresh();
    assert!(!step(&store, &id, &mut cursor)?);
    assert_eq!(cursor.processed_source_count, 0);
    let input = cursor
        .input
        .as_ref()
        .ok_or_else(|| error("Missing pending own source"))?;
    assert!(input.input_bytes.as_ref().is_some_and(|v| v.complete));
    assert_eq!(
        input
            .input_scan
            .as_ref()
            .ok_or_else(|| error("Missing own units"))?
            .unit_ordinal,
        1023
    );
    assert_eq!(
        input
            .input_version
            .as_ref()
            .ok_or_else(|| error("Missing own version"))?
            .own_protected,
        Some(true)
    );
    let mut unit = [7; 32].to_vec();
    unit.push(1);
    unit.extend_from_slice(&id.0);
    unit.extend_from_slice(&1023u32.to_be_bytes());
    let tx = store.write()?;
    assert!(crate::core::storage::reference_store::occurrence(&tx, &unit)?.is_some());
    crate::core::storage::reference_store::remove_shared_occurrence(&tx, &unit)?;
    tx.commit()?;
    assert!(step(&store, &id, &mut cursor).is_err());
    assert_eq!(saved(&store)?, cursor);
    let tx = store.write()?;
    crate::core::storage::reference_store::put_shared_occurrence(&tx, &unit)?;
    tx.commit()?;
    let mut complete = false;
    for _ in 0..32 {
        drop(store);
        store = MetadataStore::open(&path)?;
        store.unlock(&[7; 32], false)?;
        assert_eq!(saved(&store)?, cursor);
        if step(&store, &id, &mut cursor)? {
            complete = true;
            break;
        }
    }
    assert!(complete);
    assert_eq!(cursor.processed_source_count, 1);
    assert_eq!(cursor.last_source, source_key());
    assert!(cursor.current_source.is_empty() && cursor.input.is_none());
    Ok(())
}

#[test]
fn own_sources_late_pages_roots_markers_counts_and_reverse_rows_fail_closed() -> Result<()> {
    if isolate("own_sources_late_pages_roots_markers_counts_and_reverse_rows_fail_closed")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let mut store = MetadataStore::create(directory.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let own = seed(&store, 4, 9 * 1024 * 1024)?;
    let id = own.record.id;
    let mut cursor = fresh();
    assert!(!step(&store, &id, &mut cursor)?);
    let tx = store.write()?;
    let keys = pages::owned_pages(&tx, Table::UnpublishedVersions, &source_key())?;
    let last = keys
        .last()
        .ok_or_else(|| error("Missing own last page"))?
        .clone();
    let page = tx
        .get_raw(Table::LocalValuePages, &last)?
        .ok_or_else(|| error("Missing own last page bytes"))?;
    tx.remove_raw(Table::LocalValuePages, &last)?;
    tx.commit()?;
    let mut failed = false;
    for _ in 0..16 {
        if step(&store, &id, &mut cursor).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed);
    let tx = store.write()?;
    tx.put_raw(Table::LocalValuePages, &last, &page)?;
    tx.commit()?;
    // A different authenticated sealing of the identical manifest is a new root.
    let tx = store.write()?;
    let root = tx
        .get_raw(Table::UnpublishedVersions, &source_key())?
        .ok_or_else(|| error("Missing own root"))?;
    let manifest = tx.crypto().open(
        "unpublished_versions/paged-value",
        &source_key(),
        &root[8..],
    )?;
    let mut changed = root[..8].to_vec();
    changed.extend_from_slice(&tx.crypto().seal(
        "unpublished_versions/paged-value",
        &source_key(),
        &manifest,
    )?);
    tx.insert_raw(Table::UnpublishedVersions, &source_key(), &changed)?;
    tx.commit()?;
    assert!(step(&store, &id, &mut cursor).is_err());
    let tx = store.write()?;
    tx.insert_raw(Table::UnpublishedVersions, &source_key(), &root)?;
    tx.commit()?;
    for (table, key) in [
        (Table::Unpublished, SEQUENCE.to_be_bytes().to_vec()),
        (Table::UnpublishedVersions, SEQUENCE.to_be_bytes().to_vec()),
        (Table::UnpublishedProtection, reverse_key(&id)),
    ] {
        let tx = store.write()?;
        let value = tx
            .get_raw(table, &key)?
            .ok_or_else(|| error("Missing own control fixture"))?;
        tx.remove_raw(table, &key)?;
        tx.commit()?;
        assert!(step(&store, &id, &mut cursor).is_err());
        let tx = store.write()?;
        tx.put_raw(table, &key, &value)?;
        tx.commit()?;
    }
    let tx = store.write()?;
    let count = tx
        .get_raw(Table::UnpublishedVersions, &SEQUENCE.to_be_bytes())?
        .ok_or_else(|| error("Missing own count fixture"))?;
    tx.commit()?;
    for invalid in [
        0u64,
        crate::core::storage::unpublished::SOURCE_RECORD_MAX_COUNT as u64 + 1,
        u64::MAX,
    ] {
        let tx = store.write()?;
        tx.put_sealed(
            Table::UnpublishedVersions,
            &SEQUENCE.to_be_bytes(),
            &invalid,
        )?;
        tx.commit()?;
        assert!(step(&store, &id, &mut cursor).is_err());
    }
    let tx = store.write()?;
    tx.put_raw(Table::UnpublishedVersions, &SEQUENCE.to_be_bytes(), &count)?;
    let header = tx
        .get_raw(Table::VersionIndex, &id.0)?
        .ok_or_else(|| error("Missing own header fixture"))?;
    let mut location =
        entry_store::location(&tx, &id)?.ok_or_else(|| error("Missing own location fixture"))?;
    location.children_count += 1;
    tx.put_sealed(Table::VersionIndex, &id.0, &location)?;
    tx.commit()?;
    assert!(step(&store, &id, &mut cursor).is_err());
    let tx = store.write()?;
    tx.put_raw(Table::VersionIndex, &id.0, &header)?;
    tx.commit()?;
    let mut complete = false;
    for _ in 0..16 {
        if step(&store, &id, &mut cursor)? {
            complete = true;
            break;
        }
    }
    assert!(complete);
    Ok(())
}

fn field(number: u32, data: &[u8], output: &mut Vec<u8>) {
    prost::encoding::encode_varint(u64::from(number) << 3 | 2, output);
    prost::encoding::encode_varint(data.len() as u64, output);
    output.extend_from_slice(data);
}
#[test]
fn own_sources_wrapper_merge_and_position_match_native_validation() -> Result<()> {
    if isolate("own_sources_wrapper_merge_and_position_match_native_validation")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let mut store = MetadataStore::create(directory.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let own = seed(&store, 1, 0)?;
    let input = entry_store::input_message(&own)?;
    let canonical = pb::LocalUnpublishedVersion {
        input: Some(input.clone()),
        protected: true,
    }
    .encode_to_vec();
    let mut merged = vec![16, 0];
    field(1, &input.encode_to_vec(), &mut merged);
    field(1, &[], &mut merged);
    merged.extend_from_slice(&[16, 3]);
    let mut overwritten = input.clone();
    overwritten.original_record = vec![0xff];
    let mut recovered = Vec::new();
    field(1, &overwritten.encode_to_vec(), &mut recovered);
    let mut last_record = Vec::new();
    field(5, &input.original_record, &mut last_record);
    field(1, &last_record, &mut recovered);
    recovered.extend_from_slice(&[16, 1]);
    let mut duplicate_input = input.encode_to_vec();
    duplicate_input.extend_from_slice(&[24, 1]);
    let mut duplicate_input_wrapper = Vec::new();
    field(1, &duplicate_input, &mut duplicate_input_wrapper);
    duplicate_input_wrapper.extend_from_slice(&[16, 1]);
    let mut cases = vec![
        (canonical.clone(), true),
        (merged, false),
        (recovered, false),
        (duplicate_input_wrapper, false),
        (vec![16, 1], false),
    ];
    let mut truncated_ordinal = Vec::new();
    field(1, &input.encode_to_vec(), &mut truncated_ordinal);
    let mut ordinal = vec![48];
    prost::encoding::encode_varint(1u64 << 32, &mut ordinal);
    field(1, &ordinal, &mut truncated_ordinal);
    truncated_ordinal.extend_from_slice(&[16, 1]);
    cases.push((truncated_ordinal, false));
    let mut false_flag = canonical.clone();
    false_flag.extend_from_slice(&[16, 0]);
    cases.push((false_flag, false));
    let mut wrong_wire = canonical;
    field(2, b"", &mut wrong_wire);
    wrong_wire.extend_from_slice(&[16, 1]);
    cases.push((wrong_wire, false));
    for bad_input in [
        pb::LocalVersionInput {
            author: vec![6; 32],
            ..input.clone()
        },
        pb::LocalVersionInput {
            sequence: 8,
            ..input.clone()
        },
        pb::LocalVersionInput {
            ordinal: 1,
            ..input.clone()
        },
        pb::LocalVersionInput {
            key_epoch: vec![0; 31],
            ..input.clone()
        },
    ] {
        cases.push((
            pb::LocalUnpublishedVersion {
                input: Some(bad_input),
                protected: true,
            }
            .encode_to_vec(),
            false,
        ));
    }
    for (case_index, (wire, expected)) in cases.into_iter().enumerate() {
        let tx = store.write()?;
        pages::write(&tx, Table::UnpublishedVersions, &source_key(), &wire)?;
        unpublished::refresh_state_for_test(
            &tx,
            &source_key(),
            own.record.id,
            crate::core::wire::decode_message::<pb::LocalUnpublishedVersion>(&wire)
                .map(|value| value.protected)
                .unwrap_or(true),
        )?;
        tx.commit()?;
        assert_eq!(
            unpublished::protects(&store.read()?, own_device(), &own.record.id, 1).is_ok(),
            expected,
            "native case {case_index}"
        );
        let mut cursor = fresh();
        let result = step(&store, &own.record.id, &mut cursor);
        assert_eq!(result.is_ok(), expected, "stream case {case_index}");
        if expected {
            assert!(result?);
            assert_eq!(cursor.processed_source_count, 1);
        } else {
            assert_eq!(cursor, fresh());
        }
    }
    Ok(())
}

#[test]
fn own_source_deactivation_preserves_large_original_bytes_and_pages() -> Result<()> {
    if isolate("own_source_deactivation_preserves_large_original_bytes_and_pages")? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let mut store = MetadataStore::create(directory.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let own = seed(&store, 1, 9 * 1024 * 1024)?;
    let before = store
        .read()?
        .get_raw(Table::UnpublishedVersions, &source_key())?
        .unwrap();
    let pages_before = store
        .read()?
        .range_raw(Table::LocalValuePages, &[], None, usize::MAX)?;
    let tx = store.write()?;
    tx.clear(Table::VersionIndex)?;
    tx.commit()?;
    let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.write()?;
    assert!(unpublished::deactivate_original(&tx, &source_key())?);
    tx.commit()?;
    let work = measurement.finish();
    assert_eq!(work.metadata_commit_count, 1);
    assert!(work.metadata_value_read_bytes < 64 * 1024, "{work:?}");
    assert!(work.metadata_decrypted_bytes < 64 * 1024, "{work:?}");
    assert_eq!(
        store
            .read()?
            .get_raw(Table::UnpublishedVersions, &source_key())?,
        Some(before)
    );
    assert_eq!(
        store
            .read()?
            .range_raw(Table::LocalValuePages, &[], None, usize::MAX)?,
        pages_before
    );
    assert!(
        store
            .read()?
            .get_raw(Table::UnpublishedProtection, &reverse_key(&own.record.id))?
            .is_none()
    );
    assert!(!unpublished::read_source_state(&store.read()?, &source_key())?.protected);
    Ok(())
}
