// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::{FileId, IndexRecord, VersionBody, VersionRecord};
use crate::core::storage::entry_store::{CurrentEntry, VersionInput};
use crate::core::storage::metadata_store::{MetadataStore, StoredVersion};
use crate::core::wire::HashedBytes;

fn isolated(name: &str) -> bool {
    if std::env::var("CIPHERFS_ORIGINAL_DISCOVERY_CHILD").as_deref() == Ok(name) {
        return false;
    }
    let full = format!("core::storage::original_input_scan::tests::{name}");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &full, "--nocapture", "--test-threads=1"])
        .env("CIPHERFS_ORIGINAL_DISCOVERY_CHILD", name)
        .output()
        .unwrap();
    println!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

pub(super) fn integer(mut value: u64, output: &mut Vec<u8>) {
    while value >= 128 {
        output.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    output.push(value as u8);
}
pub(super) fn scalar(number: u32, value: u64, output: &mut Vec<u8>) {
    integer(u64::from(number) << 3, output);
    integer(value, output);
}
pub(super) fn bytes(number: u32, value: &[u8], output: &mut Vec<u8>) {
    integer((u64::from(number) << 3) | 2, output);
    integer(value.len() as u64, output);
    output.extend_from_slice(value);
}
fn original(padding_bytes: usize) -> Result<(pb::LocalVersionInput, VersionId, Vec<u8>)> {
    let record = VersionRecord::new(
        FileId([4; 16]),
        Vec::new(),
        "original".into(),
        VersionBody::FileTombstone,
    )?;
    let mut body = record.original_body().body().to_vec();
    if padding_bytes != 0 {
        bytes(101, &vec![11; padding_bytes], &mut body);
    }
    let id = VersionId(blake3::derive_key(
        crate::core::format::labels::VERSION_ID,
        &body,
    ));
    let record = VersionRecord::from_original_with_file(
        id,
        HashedBytes::new(body.clone()),
        crate::core::wire::VersionFile::Missing,
        &crate::core::index::manifest::NoPages,
    )?;
    let original_record = crate::core::index::encode_record_body(
        &IndexRecord::Version(record),
        crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id(),
    )?
    .body()
    .to_vec();
    Ok((
        pb::LocalVersionInput {
            key_epoch: vec![2; 32],
            author: crate::core::crypto::DeviceKey::from_seed(&[5; 32])?
                .device_id()
                .0
                .to_vec(),
            sequence: 129,
            time_epoch_ms: u64::MAX - 3,
            original_record,
            ordinal: 130,
            units: Vec::new(),
        },
        id,
        body,
    ))
}
fn decode(data: &[u8], current: bool) -> Result<StoredVersion> {
    if current {
        Ok(CurrentEntry::decode_wire(data)?.input)
    } else {
        Ok(VersionInput::decode_wire(data)?.0)
    }
}
fn current(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    scalar(1, 1, &mut output);
    bytes(2, input, &mut output);
    output
}

#[test]
fn object_current_and_archived_scans_preserve_identity_across_pages() -> Result<()> {
    if isolated("object_current_and_archived_scans_preserve_identity_across_pages") {
        return Ok(());
    }
    let master = [19; 32];
    let key = crate::core::index::ObjectIdentityKey::from_master(&master)?;
    let identity = crate::core::index::ObjectIdentity::object(&[0xa5; 1024])?;
    let record = VersionRecord::new_with_identity(
        key.file_id(&identity)?,
        Vec::new(),
        String::new(),
        VersionBody::FileTombstone,
        identity.clone(),
    )?;
    let mut body = record.original_body().body().to_vec();
    bytes(101, &vec![11; 2 * LOCAL_VALUE_PAGE_BYTES + 17], &mut body);
    let id = VersionId(blake3::derive_key(
        crate::core::format::labels::VERSION_ID,
        &body,
    ));
    let record = VersionRecord::from_original_with_file(
        id,
        HashedBytes::new(body),
        crate::core::wire::VersionFile::Key(&key),
        &crate::core::index::manifest::NoPages,
    )?;
    let (mut input, _, _) = original(0)?;
    input.original_record = crate::core::index::encode_record_body(
        &IndexRecord::Version(record),
        crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id(),
    )?
    .body()
    .to_vec();
    for is_current in [false, true] {
        let data = if is_current {
            pb::LocalCurrentEntry {
                kind: 3,
                current_input: Some(input.clone()),
                other_heads: Vec::new(),
                materialized_path: Some(String::new()),
            }
            .encode_to_vec()
        } else {
            input.encode_to_vec()
        };
        let (state, _) = finish_inner(&data, is_current, id, false, Some(&master))?;
        let semantics = state.semantics.unwrap();
        assert_eq!(semantics.namespace_kind, 2);
        assert_eq!(semantics.object_key_value, identity.object_key);
        assert!(semantics.path_complete && semantics.path_value.is_empty());
    }
    Ok(())
}

fn finish(data: &[u8], is_current: bool, id: VersionId) -> Result<(pb::LocalVersionScan, usize)> {
    finish_inner(data, is_current, id, false, None)
}

fn finish_inner(
    data: &[u8],
    is_current: bool,
    id: VersionId,
    late_fault: bool,
    master: Option<&[u8; 32]>,
) -> Result<(pb::LocalVersionScan, usize)> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("metadata.redb");
    let mut store = MetadataStore::create(&path)?;
    store.unlock(&[7; 32], false)?;
    if let Some(master) = master {
        store.initialize_object_identity(master)?;
    }
    let table = if is_current {
        Table::Entries
    } else {
        Table::Versions
    };
    let key = if is_current {
        vec![4; 16]
    } else {
        let mut key = vec![4; 16];
        key.extend_from_slice(&id.0);
        key
    };
    let tx = store.write()?;
    pages::write(&tx, table, &key, data)?;
    tx.put_sealed(Table::Settings, b"bytes", &pb::LocalValueScan::default())?;
    tx.put_sealed(Table::Settings, b"discovery", &fresh())?;
    tx.commit()?;
    let mut injected = false;
    for pass in 0..64 {
        #[cfg(feature = "work-metrics")]
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        let mut original: pb::LocalValueScan = tx.get_sealed(Table::Settings, b"bytes")?.unwrap();
        let mut state: pb::LocalVersionScan =
            tx.get_sealed(Table::Settings, b"discovery")?.unwrap();
        let mut budget = ByteBudget::default();
        let before = state.clone();
        let before_raw = original.clone();
        let complete = match advance_combined(
            &tx,
            table,
            &key,
            &id,
            &mut original,
            &mut state,
            &mut budget,
        ) {
            Ok(done) => done,
            Err(error) => {
                assert_eq!(
                    state, before,
                    "Failed discovery cannot advance its caller's checkpoint"
                );
                assert_eq!(
                    original, before_raw,
                    "Failed combined scan cannot advance raw progress"
                );
                tx.commit()?;
                return Err(error);
            }
        };
        assert!(
            state.encode_wire()?.len() < 8192,
            "No original body/array may enter discovery scratch"
        );
        tx.put_sealed(Table::Settings, b"bytes", &original)?;
        tx.put_sealed(Table::Settings, b"discovery", &state)?;
        tx.commit()?;
        #[cfg(feature = "work-metrics")]
        {
            let work = measurement.finish();
            assert!(
                work.metadata_value_read_bytes <= 8 * 1024 * 1024,
                "Every discovery writer must bound actual returned bytes"
            );
            assert!(
                work.metadata_decrypted_bytes <= 8 * 1024 * 1024,
                "Every discovery writer must bound actual decrypt bytes"
            );
        }
        if complete {
            let tx = store.read()?;
            let mut budget = ByteBudget::default();
            let mut reader =
                SourceReader::open(&tx, table, &key, &original.source_fingerprint, &mut budget)?
                    .unwrap();
            let position = state.preimage.as_ref().unwrap();
            let context = tx.crypto().version_file();
            let expected = if is_current {
                CurrentEntry::decode_wire_with_file(data, context)?.input
            } else {
                VersionInput::decode_wire_with_file(data, context)?.0
            };
            require_decoded(&state, &expected)?;
            assert_eq!(
                position.length_bytes,
                expected.record.original_body().body().len() as u64
            );
            let length = (position.length_bytes as usize).min(64);
            assert_eq!(
                reader
                    .read(position.offset_bytes, length)?
                    .unwrap()
                    .as_slice(),
                &expected.record.original_body().body()[..length]
            );
            let before = state.clone();
            let mut wrong = id;
            wrong.0[0] ^= 1;
            assert!(
                advance_combined(
                    &tx,
                    table,
                    &key,
                    &wrong,
                    &mut original,
                    &mut state,
                    &mut ByteBudget::default()
                )
                .is_err()
            );
            assert_eq!(state, before);
            return Ok((state, pass + 1));
        }
        if late_fault
            && !injected
            && state.phase == SCAN_HASH
            && state
                .preimage_hash
                .as_ref()
                .is_some_and(|hash| hash.next_chunk > 0)
        {
            let tx = store.write()?;
            let (key, _) = tx
                .range_raw(Table::LocalValuePages, &[], None, 32)?
                .pop()
                .unwrap();
            tx.remove_raw(Table::LocalValuePages, &key)?;
            tx.commit()?;
            injected = true;
        }
        drop(store);
        store = MetadataStore::open(&path)?;
        store.unlock(&[7; 32], false)?;
        if let Some(master) = master {
            store.initialize_object_identity(master)?;
        }
    }
    Err(corrupted(
        "Original discovery failed to make bounded progress",
    ))
}

#[test]
fn original_input_discovery_hashes_unaligned_unknown_bytes_and_resumes_after_reopen() -> Result<()>
{
    if isolated("original_input_discovery_hashes_unaligned_unknown_bytes_and_resumes_after_reopen")
    {
        return Ok(());
    }
    for is_current in [false, true] {
        for padding_bytes in [
            0,
            LOCAL_VALUE_PAGE_BYTES - 1025,
            LOCAL_VALUE_PAGE_BYTES + 17,
            9 * LOCAL_VALUE_PAGE_BYTES + 1025,
        ] {
            let (input, id, _) = original(padding_bytes)?;
            let input = input.encode_to_vec();
            let data = if is_current { current(&input) } else { input };
            let (scan, passes) = finish(&data, is_current, id)?;
            assert_eq!(scan.phase, SCAN_COMPLETE);
            if padding_bytes > 4 * LOCAL_VALUE_PAGE_BYTES {
                assert!(passes > 1);
            }
        }
    }
    Ok(())
}

#[test]
fn original_input_discovery_matches_protobuf_merges_and_skips_discarded_bytes() -> Result<()> {
    if isolated("original_input_discovery_matches_protobuf_merges_and_skips_discarded_bytes") {
        return Ok(());
    }
    let (input, id, body) = original(LOCAL_VALUE_PAGE_BYTES + 17)?;
    let selected_input = input.clone();
    let local = input.encode_to_vec();
    let decoded = decode(&local, false)?;
    assert_eq!(decoded.record.id, id);
    let (state, _) = finish(&local, false, id)?;
    require_decoded(&state, &decoded)?;
    let mut current = Vec::new();
    scalar(1, 1, &mut current);
    bytes(2, &selected_input.encode_to_vec(), &mut current);
    let decoded = decode(&current, true)?;
    assert_eq!(decoded.record.id, id);
    let (state, _) = finish(&current, true, id)?;
    require_decoded(&state, &decoded)?;
    let mut duplicate = local.clone();
    bytes(2, &selected_input.author, &mut duplicate);
    assert!(decode(&duplicate, false).is_err());
    assert!(finish(&duplicate, false, id).is_err());
    let _ = body;
    Ok(())
}

#[test]
fn original_input_discovery_rejects_bad_variants_groups_wire_types_and_identity() -> Result<()> {
    if isolated("original_input_discovery_rejects_bad_variants_groups_wire_types_and_identity") {
        return Ok(());
    }
    let (input, id, _) = original(0)?;
    for mode in ["variant", "duplicate", "group", "wire", "digest"] {
        let mut altered = input.clone();
        match mode {
            "variant" => altered.original_record[0] = (20 << 3) | 2,
            "duplicate" => altered
                .original_record
                .extend_from_slice(&input.original_record),
            "group" => {
                integer((200 << 3) | 3, &mut altered.original_record);
                integer((201 << 3) | 4, &mut altered.original_record);
            }
            "wire" => {
                let mut first = Vec::new();
                scalar(1, 1, &mut first);
                first.extend_from_slice(&altered.encode_to_vec());
                assert!(decode(&first, false).is_err());
                assert!(finish(&first, false, id).is_err());
                continue;
            }
            "digest" => {
                let record = VersionRecord::new(
                    FileId([4; 16]),
                    Vec::new(),
                    "different".into(),
                    VersionBody::FileTombstone,
                )?;
                altered.original_record = crate::core::index::encode_record_body(
                    &IndexRecord::Version(record),
                    crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id(),
                )?
                .body()
                .to_vec();
            }
            _ => unreachable!(),
        }
        let data = altered.encode_to_vec();
        if mode != "digest" {
            assert!(decode(&data, false).is_err(), "mode={mode}");
        }
        assert!(finish(&data, false, id).is_err(), "mode={mode}");
    }
    Ok(())
}

#[test]
fn original_input_discovery_bounds_many_unknown_fields_without_changing_selected_source()
-> Result<()> {
    if isolated(
        "original_input_discovery_bounds_many_unknown_fields_without_changing_selected_source",
    ) {
        return Ok(());
    }
    let (mut input, _, mut body) = original(0)?;
    for ordinal in 0..4097 {
        scalar(101 + ordinal as u32, ordinal, &mut body);
    }
    let id = VersionId(blake3::derive_key(
        crate::core::format::labels::VERSION_ID,
        &body,
    ));
    let record = VersionRecord::from_original_with_file(
        id,
        HashedBytes::new(body),
        crate::core::wire::VersionFile::Missing,
        &crate::core::index::manifest::NoPages,
    )?;
    input.original_record = crate::core::index::encode_record_body(
        &IndexRecord::Version(record),
        crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id(),
    )?
    .body()
    .to_vec();
    let data = input.encode_to_vec();
    let (scan, passes) = finish(&data, false, id)?;
    assert!(passes >= 1);
    require_decoded(&scan, &decode(&data, false)?)?;
    let mut invalid = scan.clone();
    invalid.frames.push(pb::LocalProtobufFrame::default());
    assert!(invalid.encode_wire().is_err());
    invalid = scan.clone();
    invalid.preimage_hash.as_mut().unwrap().complete = false;
    assert!(invalid.encode_wire().is_err());
    Ok(())
}

#[test]
fn original_input_discovery_late_missing_page_preserves_committed_identity_cursor() -> Result<()> {
    if isolated("original_input_discovery_late_missing_page_preserves_committed_identity_cursor") {
        return Ok(());
    }
    let (input, id, _) = original(9 * LOCAL_VALUE_PAGE_BYTES)?;
    assert!(finish_inner(&input.encode_to_vec(), false, id, true, None).is_err());
    Ok(())
}

#[test]
fn combined_original_chunk_carry_matches_native_derive_key_for_every_split() -> Result<()> {
    for length in [0, 1, 1023, 1024, 1025, 2048, 2049, 4096 + 17, 8192 + 1] {
        let data: Vec<_> = (0..length).map(|n| (n % 251) as u8).collect();
        let id = VersionId(blake3::derive_key(
            crate::core::format::labels::VERSION_ID,
            &data,
        ));
        for split in [1, 17, 1023, 1024, 1025, 4097] {
            let mut state = pb::LocalVersionScan {
                phase: SCAN_HASH,
                preimage: Some(pb::LocalValueSpan {
                    offset_bytes: 139,
                    length_bytes: length as u64,
                }),
                preimage_hash: Some(pb::LocalBlake3State {
                    chunk_count: (length as u64).div_ceil(1024).max(1),
                    ..Default::default()
                }),
                ..Default::default()
            };
            if data.is_empty() {
                feed(&mut state, &[], Some(&id))?;
            }
            for part in data.chunks(split) {
                feed(&mut state, part, Some(&id))?;
                let hash = state.preimage_hash.as_ref().unwrap();
                assert!(hash.pending_input.len() < 1024);
                validate_hash(hash, length as u64)?;
            }
            assert_eq!(state.phase, SCAN_COMPLETE, "length={length}, split={split}");
            require_target(&state, &id)?;
            assert!(feed(&mut state, &[1], Some(&id)).is_err());
        }
    }
    Ok(())
}

#[test]
fn combined_original_raw_tail_is_required_after_identity_has_already_completed() -> Result<()> {
    if isolated("combined_original_raw_tail_is_required_after_identity_has_already_completed") {
        return Ok(());
    }
    let (input, id, _) = original(9 * LOCAL_VALUE_PAGE_BYTES)?;
    let data = input.encode_to_vec();
    let (state, passes) = finish(&data, false, id)?;
    assert_eq!(state.phase, SCAN_COMPLETE);
    assert!(
        passes >= 4,
        "Unknown bytes outside the selected preimage still require complete raw authentication"
    );
    Ok(())
}

#[test]
fn combined_original_rejects_divergent_raw_identity_and_selected_range_checkpoints() -> Result<()> {
    if isolated("combined_original_rejects_divergent_raw_identity_and_selected_range_checkpoints") {
        return Ok(());
    }
    let (input, id, _) = original(9 * LOCAL_VALUE_PAGE_BYTES)?;
    let directory = tempfile::tempdir()?;
    let mut store = MetadataStore::create(directory.path().join("metadata.redb"))?;
    store.unlock(&[7; 32], false)?;
    let key = [4; 48];
    let tx = store.write()?;
    pages::write(&tx, Table::Versions, &key, &input.encode_to_vec())?;
    tx.commit()?;
    let tx = store.read()?;
    let mut raw = pb::LocalValueScan::default();
    let mut state = fresh();
    assert!(!advance_combined(
        &tx,
        Table::Versions,
        &key,
        &id,
        &mut raw,
        &mut state,
        &mut ByteBudget::default()
    )?);
    assert!(raw.next_page > 0);
    assert_eq!(state.phase, SCAN_HASH);
    for mode in ["identity_prefix", "range", "source"] {
        let mut altered = state.clone();
        match mode {
            "identity_prefix" => {
                let hash = altered.preimage_hash.as_mut().unwrap();
                if hash.pending_input.is_empty() {
                    hash.pending_input.push(0);
                    hash.consumed_bytes += 1;
                } else {
                    hash.pending_input.pop();
                    hash.consumed_bytes -= 1;
                }
            }
            "range" => altered.preimage.as_mut().unwrap().offset_bytes += 1,
            "source" => altered.source_fingerprint[0] ^= 1,
            _ => unreachable!(),
        }
        validate(&altered)?;
        let before = altered.clone();
        let mut altered_raw = raw.clone();
        assert!(
            advance_combined(
                &tx,
                Table::Versions,
                &key,
                &id,
                &mut altered_raw,
                &mut altered,
                &mut ByteBudget::default()
            )
            .is_err(),
            "mode={mode}"
        );
        assert_eq!(altered, before);
        assert_eq!(altered_raw, raw);
    }
    Ok(())
}

#[test]
fn version_scan_rejects_unspecified_phase() {
    assert!(validate(&pb::LocalVersionScan::default()).is_err());
    assert!(validate(&fresh()).is_ok());
}
