// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::{ContentBody, KeyEpoch, SubtreeId, UnitRef, VersionBody, VersionRecord};
use crate::core::storage::metadata_store::{FileState, MetadataStore, StoredVersion};
use crate::core::wire::{HashedBytes, WireValue};
use prost::Message;

const FILE: FileId = FileId([9; 16]);
const TARGET: VersionId = VersionId([22; 32]);

fn isolate(name: &str) -> Result<bool> {
    if std::env::var("CIPHERFS_RELATED_CURRENT_CHILD").as_deref() == Ok(name) {
        return Ok(false);
    }
    let path = format!("core::storage::related_current::tests::{name}");
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", &path, "--nocapture", "--test-threads=1"])
        .env("CIPHERFS_RELATED_CURRENT_CHILD", name)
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

fn seed(
    store: &MetadataStore,
    padding_bytes: usize,
    unit_count: usize,
    member: bool,
    sequence: u64,
) -> Result<StoredVersion> {
    let record = VersionRecord::new(
        FILE,
        vec![],
        format!("related-{sequence}"),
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
    let pages = record.manifest_pages()?;
    let mut body = record.original_body().body().to_vec();
    prost::encoding::encode_varint(101 << 3 | 2, &mut body);
    prost::encoding::encode_varint(padding_bytes as u64, &mut body);
    body.resize(body.len() + padding_bytes, 11);
    let id = VersionId(blake3::derive_key(
        crate::core::format::labels::VERSION_ID,
        &body,
    ));
    let record = VersionRecord::from_original_with_file(
        id,
        HashedBytes::new(body),
        crate::core::wire::VersionFile::Missing,
        &pages,
    )?;
    let author = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
    let input = StoredVersion {
        original_record_body: crate::core::index::encode_record_body(
            &crate::core::index::IndexRecord::Version(record.clone()),
            author,
        )?,
        record,
        device: author,
        seq: sequence,
        ordinal: 0,
        epoch: KeyEpoch([0; 32]),
        time_ms: 0,
    };
    let mut heads = vec![id];
    if member {
        heads.push(TARGET);
    }
    heads.sort();
    let tx = store.write()?;
    tx.put_version(&input)?;
    tx.put_file_state(
        &FILE,
        &FileState {
            namespace_kind: crate::core::index::NamespaceKind::Path,
            heads,
            current: id,
            path: input.record.path.clone(),
            deleted: false,
            time_ms: 0,
            directory: false,
        },
    )?;
    tx.commit()?;
    Ok(input)
}

fn step(
    store: &MetadataStore,
    value: &mut pb::LocalRelatedCurrent,
    preloaded_roots: bool,
) -> Result<Progress> {
    let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    let tx = store.write()?;
    let mut budget = ByteBudget::default();
    if preloaded_roots {
        // Model two already-required inline target reads before the nested scan.
        for _ in 0..2 {
            assert!(
                pages::SourceReader::open_scan(&tx, Table::Entries, &FILE.0, &[], &mut budget)?
                    .is_some()
            );
        }
    }
    let before = value.clone();
    let result = advance(&tx, &FILE, &TARGET, value, &mut 1023, &mut budget);
    match &result {
        Ok(_) => {
            validate(value)?;
            assert!(value.encode_to_vec().len() < 32768);
            tx.put_sealed(Table::Settings, b"related-current", &value.encode_to_vec())?;
        }
        Err(_) => assert_eq!(
            value, &before,
            "A handled source fault cannot publish nested progress"
        ),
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
fn load(store: &MetadataStore) -> Result<pb::LocalRelatedCurrent> {
    let bytes: Vec<u8> = store
        .read()?
        .get_sealed(Table::Settings, b"related-current")?
        .ok_or_else(|| error("Missing saved related fixture"))?;
    let value = crate::core::wire::decode_message(&bytes)?;
    validate(&value)?;
    Ok(value)
}
fn finish(store: &MetadataStore, value: &mut pb::LocalRelatedCurrent) -> Result<bool> {
    for _ in 0..64 {
        match step(store, value, false)? {
            Progress::Ready(protected) => return Ok(protected),
            Progress::Pending => assert!(!value.protected),
            Progress::Changed => {}
        }
    }
    Err(error("Related current fixture did not complete"))
}

#[test]
fn related_current_stream_reopens_checks_all_units_and_reuses_inline_cache() -> Result<()> {
    if isolate("related_current_stream_reopens_checks_all_units_and_reuses_inline_cache")? {
        return Ok(());
    }
    for (padding_bytes, count) in [(900 * 1024, 0), (9 * 1024 * 1024, 4097)] {
        let root = tempfile::tempdir()?;
        let path = root.path().join("related.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[7; 32], false)?;
        let expected = seed(&store, padding_bytes, count, true, 1)?;
        let native = crate::core::storage::entry_store::entry(&store.read()?, &FILE)?.unwrap();
        assert!(native.state.heads.contains(&TARGET));
        let mut value = fresh();
        let mut completed = false;
        let mut observed_reference_page = false;
        for pass in 0..64 {
            match step(&store, &mut value, count == 0)? {
                Progress::Ready(protected) => {
                    assert!(protected);
                    assert_eq!(value.selected_identity, expected.record.id.0);
                    assert_eq!(
                        value.input_scan.as_ref().unwrap().unit_ordinal,
                        count as u64
                    );
                    assert!(value.input_bytes.as_ref().unwrap().complete);
                    assert_eq!(
                        value.input_version.as_ref().unwrap().phase,
                        pb::LocalVersionScanPhase::Complete as i32
                    );
                    assert_eq!(
                        value
                            .input_version
                            .as_ref()
                            .unwrap()
                            .current
                            .as_ref()
                            .unwrap()
                            .head_count,
                        1
                    );
                    if count == 0 {
                        assert_eq!(
                            pass, 0,
                            "All nested phases must share the one cached inline root"
                        );
                    }
                    completed = true;
                    break;
                }
                Progress::Pending => {
                    assert!(!value.protected);
                    let ordinal = value.input_scan.as_ref().map_or(0, |s| s.unit_ordinal);
                    if ordinal != 0 && !observed_reference_page {
                        assert_eq!(ordinal, 1024);
                        observed_reference_page = true;
                    }
                }
                Progress::Changed => panic!("Stable fixture source cannot change"),
            }
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            value = load(&store)?;
        }
        assert!(completed);
        if count != 0 {
            assert!(observed_reference_page);
        }
    }
    Ok(())
}

#[test]
fn related_current_stream_invalidates_absence_partial_and_completed_generations() -> Result<()> {
    if isolate("related_current_stream_invalidates_absence_partial_and_completed_generations")? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut store = MetadataStore::create(root.path().join("related.redb"))?;
    store.unlock(&[7; 32], false)?;
    let mut value = fresh();
    assert!(matches!(
        step(&store, &mut value, false)?,
        Progress::Ready(false)
    ));
    seed(&store, 9 * 1024 * 1024, 0, true, 1)?;
    assert!(matches!(
        step(&store, &mut value, false)?,
        Progress::Changed
    ));
    assert_eq!(
        value.phase,
        pb::LocalRelatedCurrentPhase::ValidationInProgress as i32
    );
    assert!(!value.protected);
    assert!(matches!(
        step(&store, &mut value, false)?,
        Progress::Pending
    ));
    let old_fence = value.source_fingerprint.clone();
    seed(&store, 9 * 1024 * 1024, 0, false, 2)?;
    assert!(matches!(
        step(&store, &mut value, false)?,
        Progress::Changed
    ));
    assert_ne!(value.source_fingerprint, old_fence);
    assert_eq!(
        value.discovery.as_ref().unwrap().phase,
        pb::LocalVersionScanPhase::Fresh as i32
    );
    assert!(!finish(&store, &mut value)?);
    seed(&store, 0, 0, true, 3)?;
    assert!(matches!(
        step(&store, &mut value, false)?,
        Progress::Changed
    ));
    assert!(!value.protected);
    assert!(finish(&store, &mut value)?);
    let tx = store.write()?;
    tx.remove_raw(Table::Entries, &FILE.0)?;
    tx.commit()?;
    assert!(matches!(
        step(&store, &mut value, false)?,
        Progress::Changed
    ));
    assert_eq!(value.phase, pb::LocalRelatedCurrentPhase::Absent as i32);
    assert!(!value.protected);
    assert!(matches!(
        step(&store, &mut value, false)?,
        Progress::Ready(false)
    ));
    Ok(())
}

#[test]
fn related_current_stream_blocks_late_missing_pages_and_unverified_identity_hints() -> Result<()> {
    if isolate("related_current_stream_blocks_late_missing_pages_and_unverified_identity_hints")? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut store = MetadataStore::create(root.path().join("related.redb"))?;
    store.unlock(&[7; 32], false)?;
    seed(&store, 9 * 1024 * 1024, 0, true, 1)?;
    let mut value = fresh();
    assert!(matches!(
        step(&store, &mut value, false)?,
        Progress::Pending
    ));
    let tx = store.write()?;
    let key = pages::owned_pages(&tx, Table::Entries, &FILE.0)?
        .pop()
        .unwrap();
    let saved = tx.get_raw(Table::LocalValuePages, &key)?.unwrap();
    tx.remove_raw(Table::LocalValuePages, &key)?;
    tx.commit()?;
    let mut fault = false;
    for _ in 0..32 {
        match step(&store, &mut value, false) {
            Err(_) => {
                fault = true;
                break;
            }
            Ok(Progress::Ready(_)) => panic!("A missing original page cannot grant protection"),
            Ok(_) => assert!(!value.protected),
        }
    }
    assert!(fault);
    assert_eq!(load(&store)?, value);
    let tx = store.write()?;
    tx.put_raw(Table::LocalValuePages, &key, &saved)?;
    tx.commit()?;
    assert!(finish(&store, &mut value)?);
    let entry = crate::core::storage::entry_store::entry(&store.read()?, &FILE)?.unwrap();
    let mut input = crate::core::storage::entry_store::input_message(&entry.input)?;
    input.original_record.pop().unwrap();
    let invalid = pb::LocalCurrentEntry {
        kind: 1,
        current_input: Some(input),
        other_heads: vec![TARGET.0.to_vec()],
        ..Default::default()
    }
    .encode_to_vec();
    assert!(crate::core::storage::entry_store::CurrentEntry::decode_wire(&invalid).is_err());
    let tx = store.write()?;
    pages::write(&tx, Table::Entries, &FILE.0, &invalid)?;
    tx.commit()?;
    assert!(matches!(
        step(&store, &mut value, false)?,
        Progress::Changed
    ));
    assert!(!value.protected);
    assert!(
        finish(&store, &mut value).is_err(),
        "A matching identity hint and watched head are not authority"
    );
    assert!(!value.protected);
    Ok(())
}

#[test]
fn rejects_unspecified_phase() {
    assert!(validate(&pb::LocalRelatedCurrent::default()).is_err());
    assert!(validate(&fresh()).is_ok());
}
