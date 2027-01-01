//! Appendable index tails of a directory store: append, seal, repair, races.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cipherfs::core::crypto::DeviceKey;
use cipherfs::core::index::DeviceId;
use cipherfs::core::index::container::{self, Residue};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreError, ObjectStoreLimits,
};
use std::path::{Path, PathBuf};

#[path = "support/index_segments.rs"]
mod index_segments;
use index_segments::{key, segment_bytes};

const TARGET: u64 = 65_536;

fn store(root: &Path) -> DirectoryObjectStore {
    let store = DirectoryObjectStore::open(root, ObjectStoreLimits::default())
        .unwrap()
        .with_index_container_target_bytes(TARGET)
        .unwrap();
    assert!(
        store.index_appendable(),
        "filesystem is not on the append allow-list: {}",
        store.index_filesystem_description()
    );
    store
}

fn append(
    store: &DirectoryObjectStore,
    key: &DeviceKey,
    through: u64,
) -> cipherfs::sync::IndexAppendReport {
    let device = key.device_id();
    store
        .append_index(&device, through, None, &mut |seq| {
            Ok(Some(segment_bytes(key, seq)))
        })
        .unwrap()
}

fn walk(directory: &Path, found: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(directory) {
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else {
                found.push(path);
            }
        }
    }
}

fn files_named(root: &Path, open: bool) -> Vec<PathBuf> {
    let mut all = Vec::new();
    walk(&root.join("i"), &mut all);
    all.retain(|path| {
        path.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(".open-")
            == open
    });
    all.sort();
    all
}

fn tail_path(root: &Path, device: &DeviceId, first: u64) -> PathBuf {
    root.join(ObjectName::index_tail_path(device, first))
}

#[test]
fn the_host_directory_is_appendable() {
    let root = tempfile::tempdir().unwrap();
    store(root.path());
}

#[test]
fn appends_stay_in_one_tail_until_the_target_then_seal_under_the_content_name() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    let device = key.device_id();
    let one = append(&store, &key, 10);
    assert_eq!(one.stored_through_seq, 10);
    assert_eq!(one.appended_segments_count, 10);
    assert!(one.sealed.is_empty());
    assert_eq!(one.tail.as_ref().unwrap().first_seq, 1);
    let two = append(&store, &key, 20);
    assert_eq!(two.appended_segments_count, 10);
    assert_eq!(files_named(root.path(), true).len(), 1);
    assert!(files_named(root.path(), false).is_empty());

    let mut sealed_names = Vec::new();
    let mut through = 20;
    let mut last_report = two;
    while sealed_names.len() < 2 {
        through += 25;
        assert!(through < 5000, "nothing sealed");
        last_report = append(&store, &key, through);
        sealed_names.extend(last_report.sealed.clone());
    }
    let mut covered = 0;
    for name in &sealed_names {
        let ObjectName::SegmentContainer {
            first, last, len, ..
        } = *name
        else {
            panic!("sealed a non container name");
        };
        assert_eq!(first, covered + 1);
        covered = last;
        assert!(len >= TARGET);
        let Fetch::Found(bytes) = store.get(name).unwrap() else {
            panic!("sealed container missing");
        };
        assert!(name.matches_payload(&bytes));
        assert_eq!(
            container::decode_sealed(&bytes).unwrap().len() as u64,
            last - first + 1
        );
    }
    assert_eq!(last_report.stored_through_seq, through);
    let open = files_named(root.path(), true);
    assert!(open.len() <= 1);
    if let Some(tail) = last_report.tail {
        assert_eq!(tail.first_seq, covered + 1);
        assert_eq!(open[0], tail_path(root.path(), &device, covered + 1));
    }
}

#[test]
fn a_torn_end_is_cut_before_appending() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    append(&store, &key, 5);
    let path = tail_path(root.path(), &key.device_id(), 1);
    let before = std::fs::read(&path).unwrap();
    let mut torn = before.clone();
    let next = segment_bytes(&key, 6);
    torn.extend_from_slice(&(next.len() as u32).to_be_bytes());
    torn.extend_from_slice(&next[..next.len() / 2]);
    std::fs::write(&path, &torn).unwrap();
    let report = append(&store, &key, 8);
    assert_eq!(report.stored_through_seq, 8);
    let bytes = std::fs::read(&path).unwrap();
    let scanned = container::scan(&bytes).unwrap();
    assert_eq!(scanned.residue, Residue::None);
    assert_eq!(scanned.entries.len(), 8);
    assert!(
        scanned
            .entries
            .iter()
            .zip(1u64..)
            .all(|(e, seq)| e.seq == seq)
    );
    assert!(bytes.starts_with(&before));
}

#[test]
fn dormant_return_seals_torn_tail_without_discarding_bytes() {
    for return_start in [6, 7] {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let key = key();
        let device = key.device_id();
        append(&store, &key, 5);
        let path = tail_path(root.path(), &device, 1);
        let mut bytes = std::fs::read(&path).unwrap();
        let next = segment_bytes(&key, 6);
        bytes.extend_from_slice(&(next.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&next[..next.len() / 2]);
        std::fs::write(&path, &bytes).unwrap();

        let result = store.append_index(&device, 8, Some(return_start), &mut |seq| {
            Ok(Some(segment_bytes(&key, seq)))
        });
        if return_start == 7 {
            assert!(matches!(result, Err(ObjectStoreError::Integrity)));
            assert_eq!(std::fs::read(path).unwrap(), bytes);
            continue;
        }
        let report = result.unwrap();
        assert_eq!(report.stored_through_seq, 8);
        let sealed = ObjectName::segment_container(device, 1, 5, &bytes).unwrap();
        assert_eq!(report.sealed, [sealed]);
        let Fetch::Found(sealed_bytes) = store.get(&sealed).unwrap() else {
            panic!("sealed old tail missing");
        };
        assert_eq!(sealed_bytes, bytes);
        let scan = container::scan(&sealed_bytes).unwrap();
        assert_eq!(scan.residue, Residue::Torn);
        assert_eq!(scan.entries.last().unwrap().seq, 5);
        assert_eq!(report.tail.unwrap().first_seq, return_start);
    }
}

#[test]
fn authenticated_future_payload_at_tail_is_preserved_by_append_repair() {
    for algorithm_offset in [80, 116] {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let key = key();
        append(&store, &key, 3);
        let path = tail_path(root.path(), &key.device_id(), 1);
        let mut bytes = std::fs::read(&path).unwrap();
        let scanned = container::scan(&bytes).unwrap();
        let entry = scanned.entries[2];
        let segment = &mut bytes[entry.offset..entry.offset + entry.len];
        segment[8..12].copy_from_slice(&2u32.to_be_bytes());
        segment[algorithm_offset..algorithm_offset + 4].copy_from_slice(&99u32.to_be_bytes());
        let signed_len = segment.len() - cipherfs::core::crypto::SIGNATURE_BYTES;
        let signature = key.sign(&segment[..signed_len]);
        segment[signed_len..].copy_from_slice(&signature);
        std::fs::write(&path, &bytes).unwrap();

        // The local supported prefix ends at 2; repair must retain the complete
        // authenticated future entry beyond it instead of treating it as torn.
        store
            .append_index(&key.device_id(), 2, None, &mut |seq| {
                Ok(Some(segment_bytes(&key, seq)))
            })
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let scanned = container::scan(&bytes).unwrap();
        assert_eq!(scanned.residue, Residue::None);
        assert_eq!(scanned.entries.len(), 3);
        assert!(scanned.entries[2].unsupported);

        let unrelated = DeviceKey::from_seed(&[92; 32]).unwrap();
        let report = append(&store, &unrelated, 1);
        assert_eq!(report.stored_through_seq, 1);
        let unrelated_tail = tail_path(root.path(), &unrelated.device_id(), 1);
        assert_eq!(
            container::scan(&std::fs::read(unrelated_tail).unwrap())
                .unwrap()
                .entries
                .len(),
            1
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[test]
fn a_corrupt_middle_entry_is_an_integrity_error_and_the_file_is_untouched() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    append(&store, &key, 6);
    let path = tail_path(root.path(), &key.device_id(), 1);
    let mut bytes = std::fs::read(&path).unwrap();
    let scanned = container::scan(&bytes).unwrap();
    bytes[scanned.entries[2].offset + 60] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let device = key.device_id();
    let error = store
        .append_index(&device, 9, None, &mut |seq| {
            Ok(Some(segment_bytes(&key, seq)))
        })
        .unwrap_err();
    assert!(matches!(error, ObjectStoreError::Integrity), "{error:?}");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[test]
fn repeating_known_sequences_creates_no_duplicates() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    append(&store, &key, 12);
    let again = append(&store, &key, 12);
    assert_eq!(again.appended_segments_count, 0);
    assert_eq!(again.stored_through_seq, 12);
    let bytes = std::fs::read(tail_path(root.path(), &key.device_id(), 1)).unwrap();
    assert_eq!(container::scan(&bytes).unwrap().entries.len(), 12);
}

#[test]
fn a_different_copy_of_the_last_stored_segment_is_an_integrity_error() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    append(&store, &key, 3);
    let other = DeviceKey::from_seed(&[12; 32]).unwrap();
    let device = key.device_id();
    let error = store
        .append_index(&device, 4, None, &mut |seq| {
            let mut bytes = segment_bytes(&key, seq);
            if seq == 3 {
                bytes = segment_bytes(&other, 3);
            }
            Ok(Some(bytes))
        })
        .unwrap_err();
    assert!(matches!(error, ObjectStoreError::Integrity), "{error:?}");
}

#[test]
fn two_handles_appending_the_same_batch_leave_one_continuous_tail() {
    let root = tempfile::tempdir().unwrap();
    let key = key();
    let first = store(root.path());
    let second = store(root.path());
    std::thread::scope(|scope| {
        for handle in [&first, &second] {
            scope.spawn(|| {
                let device = key.device_id();
                handle
                    .append_index(&device, 900, None, &mut |seq| {
                        Ok(Some(segment_bytes(&key, seq)))
                    })
                    .unwrap();
            });
        }
    });
    let mut seen = Vec::new();
    for path in files_named(root.path(), false) {
        let bytes = std::fs::read(path).unwrap();
        for entry in container::decode_sealed(&bytes).unwrap() {
            seen.push(entry.seq);
        }
    }
    for path in files_named(root.path(), true) {
        let bytes = std::fs::read(path).unwrap();
        let scanned = container::scan(&bytes).unwrap();
        assert_eq!(scanned.residue, Residue::None);
        seen.extend(scanned.entries.iter().map(|entry| entry.seq));
    }
    seen.sort_unstable();
    assert_eq!(seen, (1..=900).collect::<Vec<u64>>());
}

#[test]
fn an_oversized_tail_is_sealed_before_anything_is_appended() {
    let root = tempfile::tempdir().unwrap();
    let key = key();
    let device = key.device_id();
    let path = tail_path(root.path(), &device, 1);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut bytes = container::header().to_vec();
    let mut count = 0;
    while (bytes.len() as u64) < TARGET + 100 {
        count += 1;
        container::append_entry(&mut bytes, &segment_bytes(&key, count));
    }
    std::fs::write(&path, &bytes).unwrap();
    let store = store(root.path());
    let report = append(&store, &key, count + 3);
    assert_eq!(report.sealed.len(), 1);
    assert_eq!(report.stored_through_seq, count + 3);
    let ObjectName::SegmentContainer { first, last, .. } = report.sealed[0] else {
        panic!("not a container");
    };
    assert_eq!((first, last), (1, count));
    assert_eq!(report.tail.unwrap().first_seq, count + 1);
    assert!(!path.exists());
}

#[test]
fn a_cloud_folder_store_refuses_to_append_and_creates_no_tail() {
    let root = tempfile::tempdir().unwrap();
    let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())
        .unwrap()
        .with_cloud_folder(true);
    assert!(!store.index_appendable());
    let key = key();
    let device = key.device_id();
    let error = store
        .append_index(&device, 3, None, &mut |seq| {
            Ok(Some(segment_bytes(&key, seq)))
        })
        .unwrap_err();
    assert!(
        matches!(error, ObjectStoreError::Unsupported(_)),
        "{error:?}"
    );
    assert!(files_named(root.path(), true).is_empty());
    assert!(store.list_index_tails().unwrap().is_empty());
}

#[test]
fn listings_never_show_tails_and_tail_listing_reports_them() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    let mut through = 0;
    while files_named(root.path(), false).is_empty() {
        through += 100;
        append(&store, &key, through);
    }
    append(&store, &key, through + 5);
    assert_eq!(files_named(root.path(), true).len(), 1);
    let mut after: Option<String> = None;
    loop {
        let page = store.list("i/", after.as_deref(), 1000).unwrap();
        for entry in &page.entries {
            assert!(!entry.name.contains(".open-"), "{}", entry.name);
            assert!(matches!(
                ObjectName::parse(&entry.name),
                Some(ObjectName::SegmentContainer { .. })
            ));
        }
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    let tails = store.list_index_tails().unwrap();
    assert_eq!(tails.len(), 1);
    let Fetch::Found(bytes) = store.read_index_tail(&tails[0]).unwrap() else {
        panic!("tail missing");
    };
    assert_eq!(bytes.len() as u64, tails[0].size_bytes);
}

/// Put `bytes` at the path of `name` without any check, as a damaged or
/// hostile writer could.
fn plant(root: &Path, name: &ObjectName, bytes: &[u8]) -> PathBuf {
    let path = root.join(name.to_string());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    path
}

fn assert_tail_holds(root: &Path, key: &DeviceKey, through: u64) {
    let bytes = std::fs::read(tail_path(root, &key.device_id(), 1)).unwrap();
    let scanned = container::scan(&bytes).unwrap();
    assert_eq!(scanned.residue, Residue::None);
    assert_eq!(
        scanned.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        (1..=through).collect::<Vec<_>>()
    );
}

#[test]
fn a_sealed_name_over_bytes_that_are_no_container_does_not_move_the_stored_mark() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    let device = key.device_id();
    append(&store, &key, 9);
    let garbage = vec![0xA5u8; 300];
    let name = ObjectName::segment_container(device, 10, 10, &garbage).unwrap();
    let path = plant(root.path(), &name, &garbage);
    let report = append(&store, &key, 10);
    assert_eq!(report.stored_through_seq, 10);
    assert_tail_holds(root.path(), &key, 10);
    assert_eq!(std::fs::read(path).unwrap(), garbage);
}

#[test]
fn a_valid_container_under_a_name_with_another_hash_is_ignored() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    let device = key.device_id();
    append(&store, &key, 9);
    let mut content = container::header().to_vec();
    container::append_entry(&mut content, &segment_bytes(&key, 10));
    let name = ObjectName::segment_container(device, 10, 10, b"not the content").unwrap();
    let path = plant(root.path(), &name, &content);
    let report = append(&store, &key, 10);
    assert_eq!(report.stored_through_seq, 10);
    assert_tail_holds(root.path(), &key, 10);
    assert_eq!(std::fs::read(path).unwrap(), content);
}

#[test]
fn a_container_that_covers_other_sequences_than_its_name_is_ignored() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    let device = key.device_id();
    append(&store, &key, 9);
    let mut content = container::header().to_vec();
    container::append_entry(&mut content, &segment_bytes(&key, 3));
    let name = ObjectName::segment_container(device, 10, 10, &content).unwrap();
    plant(root.path(), &name, &content);
    let report = append(&store, &key, 10);
    assert_eq!(report.stored_through_seq, 10);
    assert_tail_holds(root.path(), &key, 10);
}

#[test]
fn three_invalid_containers_in_a_row_are_an_integrity_error() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = key();
    let device = key.device_id();
    for first in [10u64, 20, 30] {
        let garbage = vec![first as u8; 100];
        let name = ObjectName::segment_container(device, first, first, &garbage).unwrap();
        plant(root.path(), &name, &garbage);
    }
    let error = store
        .append_index(&device, 40, None, &mut |seq| {
            Ok(Some(segment_bytes(&key, seq)))
        })
        .unwrap_err();
    assert!(matches!(error, ObjectStoreError::Integrity), "{error:?}");
}
