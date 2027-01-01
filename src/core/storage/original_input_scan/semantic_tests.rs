// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::tests::{bytes, integer, scalar};
use super::*;
use crate::core::index::VersionRecord;
use crate::core::storage::{entry_store::VersionInput, metadata_store::MetadataStore};
use crate::core::wire::{HashedBytes, generated as shared};

fn isolate(name: &str) -> bool {
    if std::env::var("CIPHERFS_SEMANTIC_FIELDS_CHILD").as_deref() == Ok(name) {
        return false;
    }
    let path = format!("core::storage::original_input_scan::semantic_tests::{name}");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &path, "--nocapture", "--test-threads=1"])
        .env("CIPHERFS_SEMANTIC_FIELDS_CHILD", name)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("{stdout}");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "The exact isolated semantic test must actually run"
    );
    true
}

fn tombstone() -> Vec<u8> {
    shared::VersionBody {
        namespace_kind: 1,
        object_key: vec![4; 16],
        parents: Vec::new(),
        path: "semantic".into(),
        version: Some(shared::version_body::Version::FileTombstone(
            shared::Empty {},
        )),
    }
    .encode_to_vec()
}

#[test]
fn object_semantics_require_identity_and_match_current_entry_kind() {
    if isolate("object_semantics_require_identity_and_match_current_entry_kind") {
        return;
    }
    let mut body = shared::VersionBody::decode(tombstone().as_slice()).unwrap();
    body.namespace_kind = 2;
    body.object_key = b"binary\0/key".to_vec();
    body.path.clear();
    let master = [19; 32];
    let key = crate::core::index::ObjectIdentityKey::from_master(&master).unwrap();
    let (input, id) = wrap(&body.encode_to_vec());
    let (state, _) = scan_input_with_master(&input, id, Some(&master)).unwrap();
    let expected = VersionInput::decode_wire_with_file(
        &input.encode_to_vec(),
        crate::core::wire::VersionFile::Key(&key),
    )
    .unwrap()
    .0;
    require_decoded(&state, &expected).unwrap();
    let mut altered = state.clone();
    altered.semantics.as_mut().unwrap().object_key_value.push(1);
    assert!(require_decoded(&altered, &expected).is_err());
    let semantics = state.semantics.unwrap();
    let current = pb::LocalCurrentScan {
        kind: Some(pb::LocalCurrentEntryKind::Object as i32),
        has_input: true,
        complete: true,
        ..Default::default()
    };
    crate::core::storage::original_current::require_kind(&current, &semantics).unwrap();
    let mut wrong = current;
    wrong.kind = Some(pb::LocalCurrentEntryKind::PathFile as i32);
    assert!(crate::core::storage::original_current::require_kind(&wrong, &semantics).is_err());
    for kind in [0, 3, 99] {
        body.namespace_kind = kind;
        assert!(scan(&body.encode_to_vec()).is_err());
    }
    body.namespace_kind = 2;
    for key in [Vec::new(), vec![5; 1025]] {
        body.object_key = key;
        assert!(scan(&body.encode_to_vec()).is_err());
    }
}
fn content() -> shared::ContentBody {
    shared::ContentBody {
        mtime_epoch_ns: i64::MIN,
        executable: true,
        subtree_id: None,
        content_type: Some("text/plain".into()),
        attributes: vec![shared::Attribute {
            key: "a.b".into(),
            value: b"yes".to_vec(),
        }],
        is_symlink: false,
        content: Some(shared::content_body::Content::Empty(shared::Empty {})),
    }
}
fn wrap(body: &[u8]) -> (pb::LocalVersionInput, VersionId) {
    let id = VersionId(blake3::derive_key(
        crate::core::format::labels::VERSION_ID,
        body,
    ));
    let mut original_record = Vec::new();
    bytes(1, body, &mut original_record);
    (
        pb::LocalVersionInput {
            key_epoch: vec![0; 32],
            author: crate::core::crypto::DeviceKey::from_seed(&[5; 32])
                .unwrap()
                .device_id()
                .0
                .to_vec(),
            sequence: 1,
            time_epoch_ms: 0,
            original_record,
            ordinal: 0,
            units: Vec::new(),
        },
        id,
    )
}

fn scan(body: &[u8]) -> Result<(pb::LocalVersionScan, usize)> {
    let (input, id) = wrap(body);
    scan_input(&input, id)
}

fn scan_input(
    input: &pb::LocalVersionInput,
    id: VersionId,
) -> Result<(pb::LocalVersionScan, usize)> {
    scan_input_with_master(input, id, None)
}

fn scan_input_with_master(
    input: &pb::LocalVersionInput,
    id: VersionId,
    master: Option<&[u8; 32]>,
) -> Result<(pb::LocalVersionScan, usize)> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("semantic.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    if let Some(master) = master {
        store.initialize_object_identity(master)?;
    }
    let tx = store.write()?;
    pages::write(&tx, Table::Versions, &[4; 48], &input.encode_to_vec())?;
    tx.put_sealed(Table::Settings, b"raw", &pb::LocalValueScan::default())?;
    tx.put_sealed(Table::Settings, b"semantic", &fresh())?;
    tx.commit()?;
    for pass in 0..64 {
        #[cfg(feature = "work-metrics")]
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        let mut raw: pb::LocalValueScan = tx.get_sealed(Table::Settings, b"raw")?.unwrap();
        let mut state: pb::LocalVersionScan = tx.get_sealed(Table::Settings, b"semantic")?.unwrap();
        let before = (raw.clone(), state.clone());
        let done = match advance_combined(
            &tx,
            Table::Versions,
            &[4; 48],
            &id,
            &mut raw,
            &mut state,
            &mut ByteBudget::default(),
        ) {
            Ok(done) => done,
            Err(error) => {
                assert_eq!((raw, state), before);
                tx.commit()?;
                return Err(error);
            }
        };
        tx.put_sealed(Table::Settings, b"raw", &raw)?;
        tx.put_sealed(Table::Settings, b"semantic", &state)?;
        tx.commit()?;
        #[cfg(feature = "work-metrics")]
        {
            let work = measurement.finish();
            assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
            assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
        }
        if done {
            return Ok((state, pass + 1));
        }
        drop(store);
        store = MetadataStore::open(&path)?;
        store.unlock(&[7; 32], false)?;
        if let Some(master) = master {
            store.initialize_object_identity(master)?;
        }
    }
    Err(corrupted(
        "Semantic field fixture did not resume to completion",
    ))
}

fn agree(body: &[u8]) -> Result<pb::LocalVersionScan> {
    let (input, id) = wrap(body);
    let expected = VersionInput::decode_wire(&input.encode_to_vec())?.0;
    assert_eq!(
        VersionRecord::from_original_with_file(
            id,
            HashedBytes::new(body.to_vec()),
            crate::core::wire::VersionFile::Missing,
            &crate::core::index::manifest::NoPages,
        )?
        .id,
        id
    );
    let (state, _) = scan(body)?;
    require_decoded(&state, &expected)?;
    Ok(state)
}

#[test]
fn semantic_fields_match_full_content_directory_and_oneof_merge_semantics() -> Result<()> {
    if isolate("semantic_fields_match_full_content_directory_and_oneof_merge_semantics") {
        return Ok(());
    }
    let mut body = tombstone();
    bytes(16, &content().encode_to_vec(), &mut body);
    assert!(agree(&body).is_err());
    assert!(scan(&body).is_err());
    for (version, kind) in [
        (
            shared::version_body::Version::Content(content()),
            super::super::original_semantics::KIND_CONTENT,
        ),
        (
            shared::version_body::Version::FileTombstone(shared::Empty {}),
            super::super::original_semantics::KIND_TOMBSTONE,
        ),
        (
            shared::version_body::Version::Directory(shared::DirectoryBody {
                attributes: vec![shared::Attribute {
                    key: "a.b".into(),
                    value: vec![8; 32],
                }],
            }),
            super::super::original_semantics::KIND_DIRECTORY,
        ),
    ] {
        let mut value = shared::VersionBody::decode(tombstone().as_slice()).unwrap();
        value.version = Some(version);
        assert_eq!(
            agree(&value.encode_to_vec())?
                .semantics
                .unwrap()
                .version_kind,
            kind
        );
    }
    Ok(())
}

#[test]
fn semantic_fields_match_native_recursion_boundary_for_unknown_groups() -> Result<()> {
    if isolate("semantic_fields_match_native_recursion_boundary_for_unknown_groups") {
        return Ok(());
    }
    for envelope in [false, true] {
        for depth in [98, 99, 100, 101] {
            for inner_scalar in [false, true] {
                let mut groups = Vec::new();
                for _ in 0..depth {
                    integer((101 << 3) | 3, &mut groups);
                }
                if inner_scalar {
                    scalar(102, 1, &mut groups);
                }
                for _ in 0..depth {
                    integer((101 << 3) | 4, &mut groups);
                }
                let (mut input, _) = wrap(&tombstone());
                if envelope {
                    groups.extend_from_slice(&tombstone());
                    input.original_record.clear();
                    bytes(1, &groups, &mut input.original_record);
                } else {
                    groups.extend_from_slice(&tombstone());
                    (input, _) = wrap(&groups);
                }
                let expected = VersionInput::decode_wire(&input.encode_to_vec()).is_ok();
                let preimage = if envelope {
                    tombstone()
                } else {
                    groups.clone()
                };
                let id = VersionId(blake3::derive_key(
                    crate::core::format::labels::VERSION_ID,
                    &preimage,
                ));
                let actual = scan_input(&input, id).is_ok();
                assert_eq!(
                    actual, expected,
                    "envelope={envelope}, depth={depth}, inner_scalar={inner_scalar}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn semantic_fields_resume_fragmented_final_values_without_restarting_completed_reads() -> Result<()>
{
    if isolate("semantic_fields_resume_fragmented_final_values_without_restarting_completed_reads")
    {
        return Ok(());
    }
    let padding = vec![11; LOCAL_VALUE_PAGE_BYTES];
    let mut content = Vec::new();
    // An explicit subtree is never the all-zero root.
    bytes(3, &[4; 16], &mut content);
    bytes(4, b"text/plain", &mut content);
    // The empty content reference, followed by fragmented unknown fields.
    bytes(16, &[], &mut content);
    bytes(101, &padding, &mut content);
    bytes(102, &padding, &mut content);
    bytes(103, &padding, &mut content);
    let mut body = Vec::new();
    scalar(1, 1, &mut body);
    bytes(2, &[4; 16], &mut body);
    bytes(4, b"semantic", &mut body);
    bytes(16, &content, &mut body);
    bytes(101, &padding, &mut body);
    bytes(102, &padding, &mut body);
    let (input, _) = wrap(&body);
    let expected = VersionInput::decode_wire(&input.encode_to_vec())?.0;
    let (state, passes) = scan(&body)?;
    assert!(passes > 2);
    assert!(passes < 64);
    require_decoded(&state, &expected)?;
    Ok(())
}

#[test]
fn semantic_fields_validate_overwritten_and_discarded_known_string_utf8() -> Result<()> {
    if isolate("semantic_fields_validate_overwritten_and_discarded_known_string_utf8") {
        return Ok(());
    }
    for mode in ["path", "content_type", "attribute_key", "wrong_wire"] {
        let mut body = Vec::new();
        scalar(1, 1, &mut body);
        bytes(2, &[4; 16], &mut body);
        match mode {
            "path" => {
                bytes(4, &[0xff], &mut body);
                bytes(18, &[], &mut body);
            }
            "content_type" => {
                bytes(4, b"semantic", &mut body);
                let mut value = Vec::new();
                bytes(4, &[0xff], &mut value);
                bytes(16, &[], &mut value);
                bytes(16, &value, &mut body);
            }
            "attribute_key" => {
                bytes(4, b"semantic", &mut body);
                let mut a = Vec::new();
                bytes(1, &[0xff], &mut a);
                let mut d = Vec::new();
                bytes(1, &a, &mut d);
                bytes(17, &d, &mut body);
            }
            "wrong_wire" => {
                bytes(4, b"semantic", &mut body);
                let mut c = Vec::new();
                scalar(4, 1, &mut c);
                bytes(16, &c, &mut body);
            }
            _ => unreachable!(),
        }
        let (input, _) = wrap(&body);
        assert!(
            VersionInput::decode_wire(&input.encode_to_vec()).is_err(),
            "native mode={mode}"
        );
        assert!(scan(&body).is_err(), "stream mode={mode}");
    }
    Ok(())
}

#[test]
fn semantic_fields_stream_large_overwritten_utf8_across_reopen_and_byte_quota() -> Result<()> {
    if isolate("semantic_fields_stream_large_overwritten_utf8_across_reopen_and_byte_quota") {
        return Ok(());
    }
    let mut text = vec![b'a'; LOCAL_VALUE_PAGE_BYTES - 2];
    text.extend_from_slice("🙂".as_bytes());
    text.resize(9 * LOCAL_VALUE_PAGE_BYTES + 17, b'b');
    let mut body = tombstone();
    bytes(101, &text, &mut body);
    let (input, _) = wrap(&body);
    let expected = VersionInput::decode_wire(&input.encode_to_vec())?.0;
    let (state, passes) = scan(&body)?;
    assert!(passes >= 1);
    require_decoded(&state, &expected)?;
    assert_eq!(state.semantics.unwrap().path_value, "semantic");
    Ok(())
}

#[test]
fn semantic_fields_reject_final_limits_but_keep_valid_maximum_attributes() -> Result<()> {
    if isolate("semantic_fields_reject_final_limits_but_keep_valid_maximum_attributes") {
        return Ok(());
    }
    let mut valid = content();
    valid.attributes = vec![shared::Attribute {
        key: "a.b".into(),
        value: vec![9; 4093],
    }];
    let mut message = shared::VersionBody::decode(tombstone().as_slice()).unwrap();
    message.version = Some(shared::version_body::Version::Content(valid));
    agree(&message.encode_to_vec())?;
    for mode in ["subtree", "content", "content_type", "attributes"] {
        let mut value = content();
        match mode {
            "subtree" => value.subtree_id = Some(Vec::new()),
            "content" => value.content = None,
            "content_type" => value.content_type = Some("BAD".into()),
            "attributes" => value.attributes.push(shared::Attribute {
                key: "a.b".into(),
                value: vec![],
            }),
            _ => unreachable!(),
        }
        let mut message = shared::VersionBody::decode(tombstone().as_slice()).unwrap();
        message.version = Some(shared::version_body::Version::Content(value));
        let body = message.encode_to_vec();
        let (input, _) = wrap(&body);
        assert!(VersionInput::decode_wire(&input.encode_to_vec()).is_err());
        assert!(scan(&body).is_err(), "mode={mode}");
    }
    Ok(())
}

fn reference_unit() -> crate::core::index::UnitRef {
    crate::core::index::UnitRef {
        id: [11; 32],
        plain_len: 1,
    }
}
fn wire_unit() -> shared::UnitRef {
    let unit = reference_unit();
    shared::UnitRef {
        unit_id: Some(shared::Digest {
            algorithm: 1,
            value: unit.id.to_vec(),
        }),
        plaintext_length_bytes: unit.plain_len,
    }
}

// Deliberately invokes the streamed reference reader directly: a full native
// decoder must not mask defects in its own unit/digest/total validation.
fn reference_scan(
    body: &[u8],
    units: &[crate::core::index::UnitRef],
    parents: &[VersionId],
) -> Result<pb::LocalReferenceScan> {
    let (input, id) = wrap(body);
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("references.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let tx = store.write()?;
    pages::write(&tx, Table::Versions, &[4; 48], &input.encode_to_vec())?;
    for (ordinal, parent) in parents.iter().enumerate() {
        let key = [parent.0.as_slice(), id.0.as_slice()].concat();
        tx.put_sealed(Table::VersionChildren, &key, &(ordinal as u64))?;
    }
    crate::core::storage::reference_store::put_shared(&tx, &id, units)?;
    tx.commit()?;
    let mut raw = pb::LocalValueScan::default();
    let mut source = fresh();
    for pass in 0..64 {
        let tx = store.read()?;
        if advance_combined(
            &tx,
            Table::Versions,
            &[4; 48],
            &id,
            &mut raw,
            &mut source,
            &mut ByteBudget::default(),
        )? {
            break;
        }
        assert!(pass < 63, "Original authentication must finish");
    }
    let row = pb::LocalVersionLocation {
        file_id: vec![4; 16],
        active: true,
        shared_references_held: !units.is_empty(),
        ..Default::default()
    };
    let mut scan = pb::LocalReferenceScan::default();
    for pass in 0..64 {
        #[cfg(feature = "work-metrics")]
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        let before = scan.clone();
        // Exercise the fixed first-reference path plus one extra per writer.
        let done = match crate::core::storage::original_references::advance(
            &tx,
            Table::Versions,
            &[4; 48],
            &id,
            &source,
            &row,
            &mut scan,
            &mut 1,
            &mut ByteBudget::default(),
        ) {
            Ok(done) => done,
            Err(error) => {
                assert_eq!(
                    scan, before,
                    "Handled reference faults must not publish cursor progress"
                );
                tx.commit()?;
                return Err(error);
            }
        };
        tx.put_sealed(Table::Settings, b"references", &scan.encode_to_vec())?;
        tx.commit()?;
        #[cfg(feature = "work-metrics")]
        {
            let work = measurement.finish();
            assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
            assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
        }
        assert!(scan.encode_to_vec().len() < 8192);
        if done {
            return Ok(scan);
        }
        assert!(pass < 63, "Reference traversal must finish");
        drop(store);
        store = MetadataStore::open(&path)?;
        store.unlock(&[7; 32], false)?;
        let saved: Vec<u8> = store
            .read()?
            .get_sealed(Table::Settings, b"references")?
            .unwrap();
        scan = crate::core::wire::decode_message(&saved)?;
    }
    unreachable!()
}

#[test]
fn streamed_references_merge_original_digests_and_units_across_reopen() -> Result<()> {
    if isolate("streamed_references_merge_original_digests_and_units_across_reopen") {
        return Ok(());
    }
    let parents = [VersionId([21; 32]), VersionId([22; 32])];
    let mut selected = content();
    selected.content = Some(shared::content_body::Content::Unit(wire_unit()));
    let mut message = shared::VersionBody::decode(tombstone().as_slice()).unwrap();
    message.parents = parents
        .iter()
        .map(|parent| shared::Digest {
            algorithm: 1,
            value: parent.0.to_vec(),
        })
        .collect();
    message.version = Some(shared::version_body::Version::Content(selected));
    let mut body = message.encode_to_vec();
    bytes(101, &vec![255; 2 * 1024 * 1024], &mut body);
    let (input, _) = wrap(&body);
    let native = VersionInput::decode_wire(&input.encode_to_vec())?.0;
    assert_eq!(native.record.parents, parents);
    assert_eq!(
        native.record.content().unwrap().units,
        vec![reference_unit()]
    );
    let scan = reference_scan(&body, &[reference_unit()], &parents)?;
    assert_eq!(
        (scan.parent_ordinal, scan.unit_ordinal, scan.complete),
        (2, 1, true)
    );
    assert_eq!(scan.original.unwrap().plaintext_total_bytes, 1);
    Ok(())
}

#[test]
fn streamed_references_reject_native_unit_total_and_parent_ordinal_faults() -> Result<()> {
    if isolate("streamed_references_reject_native_unit_total_and_parent_ordinal_faults") {
        return Ok(());
    }
    let good = wire_unit();
    let mut bad = Vec::new();
    let mut u = good.clone();
    u.unit_id = None;
    bad.push(u);
    let mut u = good.clone();
    u.unit_id.as_mut().unwrap().algorithm = 2;
    bad.push(u);
    let mut u = good.clone();
    u.unit_id.as_mut().unwrap().value.pop();
    bad.push(u);
    let mut u = good.clone();
    u.plaintext_length_bytes = 0;
    bad.push(u);
    let mut u = good.clone();
    u.plaintext_length_bytes = 16 * 1024 * 1024 + 1;
    bad.push(u);
    for unit in bad {
        let mut content = content();
        content.content = Some(shared::content_body::Content::Unit(unit));
        let mut message = shared::VersionBody::decode(tombstone().as_slice()).unwrap();
        message.version = Some(shared::version_body::Version::Content(content));
        let body = message.encode_to_vec();
        let (input, _) = wrap(&body);
        assert!(VersionInput::decode_wire(&input.encode_to_vec()).is_err());
        assert!(reference_scan(&body, &[reference_unit()], &[]).is_err());
    }
    let parent = VersionId([22; 32]);
    let mut body = tombstone();
    for _ in 0..2 {
        bytes(
            3,
            &shared::Digest {
                algorithm: 1,
                value: parent.0.to_vec(),
            }
            .encode_to_vec(),
            &mut body,
        );
    }
    assert!(reference_scan(&body, &[], &[parent]).is_err());
    Ok(())
}

fn scan_current_bytes(bytes: &[u8], id: VersionId) -> Result<(pb::LocalVersionScan, usize)> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("current.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    let tx = store.write()?;
    pages::write(&tx, Table::Entries, &[4; 16], bytes)?;
    tx.commit()?;
    let mut raw = pb::LocalValueScan::default();
    let mut scan = fresh();
    for pass in 0..128 {
        #[cfg(feature = "work-metrics")]
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        let before = (raw.clone(), scan.clone());
        let complete = match advance_combined(
            &tx,
            Table::Entries,
            &[4; 16],
            &id,
            &mut raw,
            &mut scan,
            &mut ByteBudget::default(),
        ) {
            Ok(complete) => complete,
            Err(error) => {
                assert_eq!((raw, scan), before);
                tx.commit()?;
                return Err(error);
            }
        };
        tx.put_sealed(Table::Settings, b"current-raw", &raw)?;
        tx.put_sealed(Table::Settings, b"current-scan", &scan)?;
        tx.commit()?;
        #[cfg(feature = "work-metrics")]
        {
            let work = measurement.finish();
            assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
            assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
        }
        assert!(scan.encode_to_vec().len() < 16384);
        if complete {
            return Ok((scan, pass + 1));
        }
        drop(store);
        store = MetadataStore::open(&path)?;
        store.unlock(&[7; 32], false)?;
        let tx = store.read()?;
        raw = tx.get_sealed(Table::Settings, b"current-raw")?.unwrap();
        scan = tx.get_sealed(Table::Settings, b"current-scan")?.unwrap();
        drop(tx);
    }
    Err(corrupted("Current entry fixture did not complete"))
}

#[test]
fn current_entry_stream_checks_native_kind_heads_and_all_path_occurrences() -> Result<()> {
    if isolate("current_entry_stream_checks_native_kind_heads_and_all_path_occurrences") {
        return Ok(());
    }
    let (input, id) = wrap(&tombstone());
    let valid = pb::LocalCurrentEntry {
        kind: 1,
        current_input: Some(input),
        other_heads: vec![vec![1; 32], vec![2; 32]],
        materialized_path: Some("derived/path".into()),
    }
    .encode_to_vec();
    assert!(crate::core::storage::entry_store::CurrentEntry::decode_wire(&valid).is_ok());
    scan_current_bytes(&valid, id)?;
    let mut faults = Vec::new();
    let mut invalid = valid.clone();
    scalar(1, 0, &mut invalid);
    faults.push(("kind", invalid));
    let mut invalid = valid.clone();
    bytes(3, &[2; 32], &mut invalid);
    faults.push(("duplicate head", invalid));
    let mut invalid = valid.clone();
    bytes(3, &[0; 32], &mut invalid);
    faults.push(("head order", invalid));
    let mut invalid = valid.clone();
    bytes(3, &id.0, &mut invalid);
    faults.push(("selected head", invalid));
    let mut invalid = valid.clone();
    bytes(3, &[3; 31], &mut invalid);
    faults.push(("head length", invalid));
    let mut invalid = valid.clone();
    bytes(4, b"../bad", &mut invalid);
    faults.push(("final path", invalid));
    let mut invalid = valid.clone();
    bytes(4, &[255], &mut invalid);
    bytes(4, b"later", &mut invalid);
    faults.push(("overwritten UTF-8", invalid));
    let mut message = shared::VersionBody::decode(tombstone().as_slice()).unwrap();
    message.version = Some(shared::version_body::Version::Content(content()));
    let body = message.encode_to_vec();
    let (input, content_id) = wrap(&body);
    let mismatch = pb::LocalCurrentEntry {
        kind: 2,
        current_input: Some(input),
        ..Default::default()
    }
    .encode_to_vec();
    assert!(crate::core::storage::entry_store::CurrentEntry::decode_wire(&mismatch).is_err());
    assert!(
        scan_current_bytes(&mismatch, content_id).is_err(),
        "content kind mismatch"
    );
    for (fault, invalid) in faults {
        assert!(
            crate::core::storage::entry_store::CurrentEntry::decode_wire(&invalid).is_err(),
            "native must reject {fault}"
        );
        assert!(
            scan_current_bytes(&invalid, id).is_err(),
            "stream must reject {fault}"
        );
    }
    Ok(())
}

#[test]
fn current_entry_stream_resumes_large_overwritten_paths_and_fragmented_heads() -> Result<()> {
    if isolate("current_entry_stream_resumes_large_overwritten_paths_and_fragmented_heads") {
        return Ok(());
    }
    let mut message = shared::VersionBody::decode(tombstone().as_slice()).unwrap();
    message.version = Some(shared::version_body::Version::DirectoryTombstone(
        shared::Empty {},
    ));
    let mut body = message.encode_to_vec();
    let mut text = vec![b'a'; 3 * LOCAL_VALUE_PAGE_BYTES + 17];
    let crossing = LOCAL_VALUE_PAGE_BYTES - 2;
    text[crossing..crossing + 4].copy_from_slice("🙂".as_bytes());
    bytes(101, &text, &mut body);
    let (input, id) = wrap(&body);
    let entry = pb::LocalCurrentEntry {
        kind: 2,
        current_input: Some(input),
        other_heads: [1, 2, 3, 4].into_iter().map(|h| vec![h; 32]).collect(),
        materialized_path: Some("valid/materialized".into()),
    }
    .encode_to_vec();
    let native = crate::core::storage::entry_store::CurrentEntry::decode_wire(&entry)?;
    let (scan, passes) = scan_current_bytes(&entry, id)?;
    assert!(passes >= 1);
    let current = scan.current.unwrap();
    assert_eq!(current.head_count, 4);
    assert_eq!(current.last_head, [4; 32]);
    assert_eq!(
        current.materialized_path_value.as_deref(),
        Some(native.state.path.as_str())
    );
    assert_eq!(
        current.kind,
        Some(pb::LocalCurrentEntryKind::PathDirectory as i32)
    );
    assert!(native.state.directory);
    Ok(())
}

#[test]
fn semantic_cursor_rejects_unspecified_phase_and_kind() {
    let mut value = super::super::original_semantics::fresh();
    assert!(super::super::original_semantics::validate(&value).is_ok());
    value.phase = 0;
    assert!(super::super::original_semantics::validate(&value).is_err());
    value = super::super::original_semantics::fresh();
    value.version_kind = 0;
    assert!(super::super::original_semantics::validate(&value).is_err());
}

#[test]
fn current_scan_rejects_explicit_unspecified_kind() {
    let mut value = pb::LocalCurrentScan::default();
    assert!(super::super::original_current::validate(&value).is_ok());
    value.kind = Some(0);
    assert!(super::super::original_current::validate(&value).is_err());
}
