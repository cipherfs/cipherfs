// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::{ContentBody, KeyEpoch, SubtreeId, UnitRef, VersionBody, VersionRecord};
use crate::core::storage::{
    entry_store, local_value_pages as pages,
    metadata_store::{MetadataStore, StoredVersion},
};
use crate::core::wire::{HashedBytes, WireValue};
use prost::Message;
const FILE: FileId = FileId([8; 16]);
const PARENT: VersionId = VersionId([22; 32]);

fn isolate(name: &str) -> Result<bool> {
    if std::env::var("CIPHERFS_CHILD_SOURCE_CHILD").as_deref() == Ok(name) {
        return Ok(false);
    }
    let path = format!("core::storage::child_input::tests::{name}");
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", &path, "--nocapture", "--test-threads=1"])
        .env("CIPHERFS_CHILD_SOURCE_CHILD", name)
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
fn pad_version_record(record: VersionRecord, padding_bytes: usize) -> Result<VersionRecord> {
    if padding_bytes == 0 {
        return Ok(record);
    }
    let mut body_bytes = record.original_body().body().to_vec();
    prost::encoding::encode_varint(101 << 3 | 2, &mut body_bytes);
    prost::encoding::encode_varint(padding_bytes as u64, &mut body_bytes);
    body_bytes.resize(body_bytes.len() + padding_bytes, 11);
    let padded_body = HashedBytes::new(body_bytes);
    let padded_id = VersionId(blake3::derive_key(
        crate::core::format::labels::VERSION_ID,
        padded_body.body(),
    ));
    VersionRecord::from_original_with_file(
        padded_id,
        padded_body,
        crate::core::wire::VersionFile::Local(record.file),
        &record.manifest_pages()?,
    )
}
fn seed(
    store: &MetadataStore,
    selected_padding_bytes: usize,
    archived_padding_bytes: Option<usize>,
    unit_count: usize,
) -> Result<VersionId> {
    let padding_bytes = selected_padding_bytes.max(archived_padding_bytes.unwrap_or(0));
    let record = pad_version_record(
        VersionRecord::new(
            FILE,
            vec![VersionId([21; 32]), PARENT],
            "child".into(),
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
        )?,
        padding_bytes,
    )?;
    let device = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
    let canonical = crate::core::index::encode_record_body(
        &crate::core::index::IndexRecord::Version(record.clone()),
        device,
    )?;
    let selected = StoredVersion {
        original_record_body: canonical,
        record: record.clone(),
        device,
        seq: 3,
        ordinal: 0,
        epoch: KeyEpoch([0; 32]),
        time_ms: 0,
    };
    let tx = store.write()?;
    tx.put_version(&selected)?;
    if let Some(archived_padding) = archived_padding_bytes {
        let archive = StoredVersion { seq: 4, ..selected };
        tx.retain_version_input(&archive)?;
        if archived_padding != selected_padding_bytes {
            let full = entry_store::input_message(&archive)?;
            tx.put_sealed(
                Table::Versions,
                &entry_store::archived_key(&FILE, &record.id),
                &entry_store::ArchivedInput(full),
            )?;
        }
    }
    assert!(
        tx.version_location_predecessor(&record.id.0)?
            .ok_or_else(|| Error::Corrupted("Missing child fixture header".into()))?
            .1
            .len()
            <= 256
    );
    let row = entry_store::location(&tx, &record.id)?
        .ok_or_else(|| Error::Corrupted("Missing child fixture location".into()))?;
    let expected = entry_store::read_input_identity(&tx, &record.id, &row, true)?;
    assert_eq!(
        expected.seq,
        if archived_padding_bytes.is_some() {
            4
        } else {
            3
        }
    );
    tx.commit()?;
    Ok(record.id)
}
fn step(
    store: &MetadataStore,
    child: VersionId,
    parent: VersionId,
    ordinal: u64,
    value: &mut pb::LocalChildInput,
    references: &mut pb::LocalReferenceScan,
    preload: bool,
) -> Result<bool> {
    let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.write()?;
    let (row, fence) = entry_store::location_with_fence(&tx, &child)?
        .ok_or_else(|| error("Missing child fixture"))?;
    let mut budget = ByteBudget::default();
    if preload {
        for _ in 0..3 {
            assert!(
                SourceReader::open_scan(
                    &tx,
                    Table::Versions,
                    &entry_store::version_key(&FILE, &child),
                    &[],
                    &mut budget
                )?
                .is_some()
            );
        }
    }
    let before = (value.clone(), references.clone());
    let result = advance(
        &tx,
        &child,
        &parent,
        ordinal,
        &row,
        &fence,
        value,
        references,
        &mut 1023,
        &mut budget,
    );
    if result.is_err() {
        assert_eq!((value.clone(), references.clone()), before);
    } else {
        validate(value)?;
        assert!(value.encode_to_vec().len() + references.encode_to_vec().len() < 32768);
        tx.put_sealed(Table::Settings, b"child", &value.encode_to_vec())?;
        tx.put_sealed(Table::Settings, b"child-refs", &references.encode_to_vec())?;
    }
    tx.commit()?;
    let work = measurement.finish();
    assert!(
        work.metadata_value_read_bytes <= 8 * 1024 * 1024,
        "{work:?}"
    );
    assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024, "{work:?}");
    result
}
#[test]
fn child_sources_do_not_starve_when_caller_already_validated_other_roots() -> Result<()> {
    if isolate("child_sources_do_not_starve_when_caller_already_validated_other_roots")? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let child = seed(&store, 900 * 1024, Some(900 * 1024 + 1), 1)?;
    let mut value = fresh();
    let mut references = pb::LocalReferenceScan::default();
    let mut complete = false;
    for _ in 0..8 {
        if step(&store, child, PARENT, 1, &mut value, &mut references, true)? {
            complete = true;
            break;
        }
    }
    assert!(
        complete,
        "Valid near-limit source roots must make bounded forward progress"
    );
    assert_eq!(value.phase, CHILD_COMPLETE);
    assert_eq!(references.original.unwrap().watched_parent, PARENT.0);
    Ok(())
}

#[test]
fn child_sources_reopen_stream_units_and_preserve_archival_fallback() -> Result<()> {
    if isolate("child_sources_reopen_stream_units_and_preserve_archival_fallback")? {
        return Ok(());
    }
    for archive in [None, Some(0), Some(9 * 1024 * 1024)] {
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[7; 32], false)?;
        let child = seed(&store, 0, archive, 4097)?;
        {
            let tx = store.read()?;
            let key = entry_store::version_key(&FILE, &child);
            let raw = tx.get_raw(Table::Versions, &key)?.unwrap();
            assert!(raw.starts_with(b"\0CFSVPAG"));
            let body = tx.crypto().open("versions/paged-value", &key, &raw[8..])?;
            let manifest = pb::LocalValueManifest::decode_wire(&body)?;
            if archive != Some(9 * 1024 * 1024) {
                assert!(manifest.single_page_source);
                assert_eq!(manifest.page_hashes.len(), 1);
            }
            if archive == Some(0) {
                let slot = tx
                    .get_sealed::<entry_store::ArchivedInput>(
                        Table::Versions,
                        &entry_store::archived_key(&FILE, &child),
                    )?
                    .unwrap();
                assert!(slot.0.original_record.is_empty());
            }
        }
        let mut value = fresh();
        let mut references = pb::LocalReferenceScan::default();
        let mut complete = false;
        let mut first_reference_page = None;
        for _ in 0..64 {
            if step(&store, child, PARENT, 1, &mut value, &mut references, false)? {
                complete = true;
                break;
            }
            if references.unit_ordinal != 0 && first_reference_page.is_none() {
                first_reference_page = Some(references.unit_ordinal);
            }
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            let tx = store.read()?;
            let bytes: Vec<u8> = tx.get_sealed(Table::Settings, b"child")?.unwrap();
            value = crate::core::wire::decode_message(&bytes)?;
            let bytes: Vec<u8> = tx.get_sealed(Table::Settings, b"child-refs")?.unwrap();
            references = crate::core::wire::decode_message(&bytes)?;
        }
        assert!(complete);
        assert_eq!(first_reference_page, Some(1023));
        assert_eq!(references.unit_ordinal, 4097);
        assert_eq!(
            references.original.as_ref().unwrap().watched_parent,
            PARENT.0
        );
        assert_eq!(value.archived_full_input, archive.is_some_and(|n| n != 0));
        if archive == Some(0) {
            assert_eq!(
                value.archived_version.as_ref().unwrap().phase,
                pb::LocalVersionScanPhase::LocalEnvelope as i32
            );
            assert!(value.archived_bytes.as_ref().unwrap().complete);
        }
    }
    Ok(())
}

#[test]
fn child_sources_block_late_archival_faults_wrong_parent_and_partial_replacement() -> Result<()> {
    if isolate("child_sources_block_late_archival_faults_wrong_parent_and_partial_replacement")? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let child = seed(&store, 0, Some(9 * 1024 * 1024), 4)?;
    let mut value = fresh();
    let mut references = pb::LocalReferenceScan::default();
    assert!(!step(
        &store,
        child,
        PARENT,
        1,
        &mut value,
        &mut references,
        false
    )?);
    let key = entry_store::archived_key(&FILE, &child);
    let tx = store.write()?;
    let last = pages::owned_pages(&tx, Table::Versions, &key)?
        .pop()
        .unwrap();
    let saved = tx.get_raw(Table::LocalValuePages, &last)?.unwrap();
    tx.remove_raw(Table::LocalValuePages, &last)?;
    tx.commit()?;
    let mut fault = false;
    for _ in 0..32 {
        match step(&store, child, PARENT, 1, &mut value, &mut references, false) {
            Err(_) => {
                fault = true;
                break;
            }
            Ok(done) => assert!(!done),
        }
    }
    assert!(fault);
    let tx = store.write()?;
    tx.put_raw(Table::LocalValuePages, &last, &saved)?;
    tx.commit()?;
    let mut done = false;
    for _ in 0..32 {
        if step(&store, child, PARENT, 1, &mut value, &mut references, false)? {
            done = true;
            break;
        }
    }
    assert!(done);
    for ordinal in [0, 2, u64::MAX] {
        assert!(
            step(
                &store,
                child,
                PARENT,
                ordinal,
                &mut Default::default(),
                &mut Default::default(),
                false
            )
            .is_err()
        );
    }
    let phantom = VersionId([23; 32]);
    let tx = store.write()?;
    let extra = [phantom.0.as_slice(), child.0.as_slice()].concat();
    tx.put_sealed(Table::VersionChildren, &extra, &0u64)?;
    tx.commit()?;
    assert!(
        step(
            &store,
            child,
            phantom,
            0,
            &mut Default::default(),
            &mut Default::default(),
            false
        )
        .is_err(),
        "An extra retained edge cannot substitute for an original parent witness"
    );
    // A handled archive-integrity failure must precede selected/header/source mutations.
    let tx = store.write()?;
    let mut bad = saved.clone();
    *bad.last_mut().unwrap() ^= 1;
    tx.put_raw(Table::LocalValuePages, &last, &bad)?;
    tx.commit()?;
    let tx = store.write()?;
    let row = entry_store::location(&tx, &child)?.unwrap();
    let mut replacement = entry_store::read_input_identity(&tx, &child, &row, false)?;
    replacement.seq = 5;
    let old_header = tx.version_location_predecessor(&child.0)?;
    let old_selected = tx.get_raw(Table::Versions, &entry_store::version_key(&FILE, &child))?;
    assert!(tx.put_version(&replacement).is_err());
    assert_eq!(tx.version_location_predecessor(&child.0)?, old_header);
    assert_eq!(
        tx.get_raw(Table::Versions, &entry_store::version_key(&FILE, &child))?,
        old_selected
    );
    let mut hint = replacement.device.0.to_vec();
    hint.extend_from_slice(&5u64.to_be_bytes());
    hint.extend_from_slice(&0u32.to_be_bytes());
    hint.push(1);
    hint.extend_from_slice(&FILE.0);
    hint.extend_from_slice(&child.0);
    assert!(tx.get_raw(Table::AuthorIndex, &hint)?.is_none());
    tx.commit()?;
    let tx = store.write()?;
    tx.put_raw(Table::LocalValuePages, &last, &saved)?;
    tx.commit()?;
    let old = store.read()?;
    let old_row = entry_store::location(&old, &child)?.unwrap();
    let tx = store.write()?;
    tx.put_version(&replacement)?;
    tx.commit()?;
    assert!(
        !entry_store::location(&store.read()?, &child)?
            .unwrap()
            .has_archived_input
    );
    assert!(store.read()?.get_raw(Table::Versions, &key)?.is_none());
    assert_eq!(
        entry_store::read_input_identity(&old, &child, &old_row, true)?.seq,
        4,
        "An old reader retains the complete archived source across replacement"
    );
    Ok(())
}

#[test]
fn rejects_unspecified_phase() {
    assert!(validate(&pb::LocalChildInput::default()).is_err());
    assert!(validate(&fresh()).is_ok());
}
