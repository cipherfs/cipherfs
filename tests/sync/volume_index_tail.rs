//! Index tails across the volumes of one group.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cipherfs::core::Vault;
use cipherfs::core::index::container::{self, Residue};
use cipherfs::core::storage::VolumeConfig;
use cipherfs::sync::volumes::{VolumeGroupStore, add_volume_store};
use cipherfs::sync::{DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreLimits};
use std::path::{Path, PathBuf};

#[path = "support/index_segments.rs"]
mod index_segments;
use index_segments::{key, segment_bytes};

const TARGET: u64 = 65_536;

struct Group {
    _root: tempfile::TempDir,
    disks: Vec<PathBuf>,
    store: VolumeGroupStore,
}

fn group() -> Group {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    let vault = Vault::create(path.join("vault"), "pw").unwrap();
    let disks: Vec<PathBuf> = (0..3)
        .map(|n| {
            let disk = path.join(format!("disk-{n}"));
            std::fs::create_dir(&disk).unwrap();
            disk
        })
        .collect();
    let config = add_volume_store(
        &vault,
        disks.iter().cloned().map(VolumeConfig::new).collect(),
        3,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )
    .unwrap();
    let store = VolumeGroupStore::open(&config.location)
        .unwrap()
        .with_index_container_target_bytes(TARGET)
        .unwrap();
    assert!(store.index_appendable());
    Group {
        _root: root,
        disks,
        store,
    }
}

fn append(store: &dyn ObjectStore, through: u64) -> cipherfs::sync::IndexAppendReport {
    let key = key();
    store
        .append_index(&key.device_id(), through, None, &mut |seq| {
            Ok(Some(segment_bytes(&key, seq)))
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

/// Relative paths and bytes of every index file below one disk.
fn index_files(disk: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    walk(&disk.join("i"), &mut all);
    all.sort();
    all.into_iter()
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap();
            (path.strip_prefix(disk).unwrap().to_path_buf(), bytes)
        })
        .collect()
}

fn all_sequences(files: &[(PathBuf, Vec<u8>)]) -> Vec<u64> {
    let mut seqs = Vec::new();
    for (_, bytes) in files {
        let scanned = container::scan(bytes).unwrap();
        assert_eq!(scanned.residue, Residue::None);
        seqs.extend(scanned.entries.iter().map(|entry| entry.seq));
    }
    seqs.sort_unstable();
    seqs
}

#[test]
fn directory_tail_continues_after_its_checkpoint_prefix_is_removed() {
    let root = tempfile::tempdir().unwrap();
    let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())
        .unwrap()
        .with_index_container_target_bytes(TARGET)
        .unwrap();
    let key = key();
    let device = key.device_id();
    let mut through = 0;
    let sealed = loop {
        through += 40;
        assert!(through < 5000);
        let report = append(&store, through);
        if !report.sealed.is_empty() {
            break report.sealed;
        }
    };
    let covered = sealed
        .iter()
        .filter_map(|name| {
            if let ObjectName::SegmentContainer { last, .. } = name {
                Some(*last)
            } else {
                None
            }
        })
        .max()
        .unwrap();
    for name in sealed {
        store.delete(&name).unwrap();
    }
    let result = store.append_index(&device, through + 1, None, &mut |seq| {
        Ok(Some(segment_bytes(&key, seq)))
    });
    assert!(matches!(
        result,
        Err(cipherfs::sync::ObjectStoreError::Integrity)
    ));
    let before = index_files(root.path());
    let short_proof =
        store.append_index_after_checkpoint(&device, through + 1, None, covered - 1, &mut |seq| {
            Ok(Some(segment_bytes(&key, seq)))
        });
    assert!(matches!(
        short_proof,
        Err(cipherfs::sync::ObjectStoreError::Integrity)
    ));
    assert_eq!(index_files(root.path()), before);
    let got = store
        .append_index_after_checkpoint(&device, through + 1, None, covered, &mut |seq| {
            assert!(seq > covered);
            Ok(Some(segment_bytes(&key, seq)))
        })
        .unwrap();
    assert_eq!(got.stored_through_seq, through + 1);
    assert_eq!(
        all_sequences(&index_files(root.path())),
        ((covered + 1)..=(through + 1)).collect::<Vec<_>>()
    );
}

#[test]
fn three_volumes_hold_identical_tail_and_container_bytes() {
    let group = group();
    let mut through = 0;
    while index_files(&group.disks[0])
        .iter()
        .all(|(path, _)| path.to_str().unwrap().contains(".open-"))
    {
        through += 40;
        assert!(through < 5000);
        append(&group.store, through);
    }
    append(&group.store, through + 7);
    let reference = index_files(&group.disks[0]);
    assert!(reference.len() >= 2);
    for disk in &group.disks[1..] {
        assert_eq!(index_files(disk), reference);
    }
    let tails = group.store.list_index_tails().unwrap();
    assert_eq!(tails.len(), 1);
    let Fetch::Found(bytes) = group.store.read_index_tail(&tails[0]).unwrap() else {
        panic!("tail missing");
    };
    assert_eq!(bytes.len() as u64, tails[0].size_bytes);
}

#[test]
fn a_lagging_volume_catches_up_through_the_group() {
    let group = group();
    let key = key();
    // The other two volumes advance without the third.
    for disk in &group.disks[..2] {
        let directory = DirectoryObjectStore::open(disk, ObjectStoreLimits::default())
            .unwrap()
            .with_index_container_target_bytes(TARGET)
            .unwrap();
        directory
            .append_index(&key.device_id(), 500, None, &mut |seq| {
                Ok(Some(segment_bytes(&key, seq)))
            })
            .unwrap();
    }
    assert!(index_files(&group.disks[2]).is_empty());
    let report = append(&group.store, 520);
    assert_eq!(report.stored_through_seq, 520);
    let reference = index_files(&group.disks[0]);
    assert_eq!(all_sequences(&reference), (1..=520).collect::<Vec<u64>>());
    for disk in &group.disks[1..] {
        assert_eq!(index_files(disk), reference);
    }
}

#[test]
fn one_volume_sealed_and_another_still_open_read_back_complete_and_unduplicated() {
    let group = group();
    let key = key();
    // Volume 0 is ahead and sealed; volume 1 holds a short open tail.
    let ahead = DirectoryObjectStore::open(&group.disks[0], ObjectStoreLimits::default())
        .unwrap()
        .with_index_container_target_bytes(TARGET)
        .unwrap();
    let mut through = 0;
    let mut sealed = Vec::new();
    while sealed.is_empty() {
        through += 50;
        sealed = ahead
            .append_index(&key.device_id(), through, None, &mut |seq| {
                Ok(Some(segment_bytes(&key, seq)))
            })
            .unwrap()
            .sealed;
    }
    let behind = DirectoryObjectStore::open(&group.disks[1], ObjectStoreLimits::default())
        .unwrap()
        .with_index_container_target_bytes(TARGET)
        .unwrap();
    behind
        .append_index(&key.device_id(), 30, None, &mut |seq| {
            Ok(Some(segment_bytes(&key, seq)))
        })
        .unwrap();
    let ObjectName::SegmentContainer { last, .. } = sealed[0] else {
        panic!("not a container");
    };
    // The union listing names the sealed container; the tail comes from volume 1.
    let page = group.store.list("i/", None, 1000).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, sealed[0].to_string());
    // Volume 0 continues in a new tail after its seal; volume 1 still has the first one.
    let tails = group.store.list_index_tails().unwrap();
    assert_eq!(
        tails.iter().map(|tail| tail.first_seq).collect::<Vec<_>>(),
        vec![1, last + 1]
    );
    let tails = &tails[..1];
    let Fetch::Found(sealed_bytes) = group.store.get(&sealed[0]).unwrap() else {
        panic!("sealed container missing");
    };
    let mut seen: Vec<u64> = container::decode_sealed(&sealed_bytes)
        .unwrap()
        .iter()
        .map(|entry| entry.seq)
        .collect();
    assert_eq!(seen.last().copied(), Some(last));
    let Fetch::Found(tail_bytes) = group.store.read_index_tail(&tails[0]).unwrap() else {
        panic!("tail missing");
    };
    let tail_seqs: Vec<u64> = container::scan(&tail_bytes)
        .unwrap()
        .entries
        .iter()
        .map(|entry| entry.seq)
        .collect();
    assert_eq!(tail_seqs, (1..=30).collect::<Vec<u64>>());
    // A reader merges by sequence, preferring the container.
    seen.extend(tail_seqs.into_iter().filter(|seq| *seq > last));
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen, (1..=last).collect::<Vec<u64>>());
}
