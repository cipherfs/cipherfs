//! Directories derive from file paths or explicit synchronized entries.
#![allow(clippy::unwrap_used)]

mod common;
use cipherfs::core::{EntryKind, Error};
use common::{device, exchange, second_device};

#[test]
fn removing_a_directory_tombstones_every_file_below_it() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    for path in ["docs/a", "docs/b", "docs/deep/c", "other/d"] {
        a.write_file(path, path.as_bytes()).unwrap();
    }
    exchange(&a, &b);
    a.remove_directory("docs").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(matches!(
            vault.list_directory("docs"),
            Err(Error::NotFound(_))
        ));
        assert_eq!(vault.read_file("other/d").unwrap(), b"other/d");
        let trash = vault.list_trash("").unwrap();
        assert_eq!(trash.len(), 1);
        assert_eq!((trash[0].path.as_str(), trash[0].file_count), ("docs", 3));
        for path in ["docs/a", "docs/b", "docs/deep/c"] {
            let history = vault.file_history(path).unwrap();
            assert!(history[0].is_tombstone && history[0].is_current);
        }
    }
    assert_eq!(a.restore_trash_prefix("docs/deep").unwrap().restored, 1);
    exchange(&a, &b);
    assert_eq!(b.read_file("docs/deep/c").unwrap(), b"docs/deep/c");
}

#[test]
fn empty_directories_synchronize() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    let before = a.local_frontier().unwrap();
    a.create_directory("empty").unwrap();
    a.create_directory("empty/inner").unwrap();
    a.flush_pending_records().unwrap();
    assert_ne!(a.local_frontier().unwrap(), before);
    exchange(&a, &b);
    for vault in [&a, &b] {
        let top = vault.list("").unwrap();
        assert_eq!(top.len(), 1);
        assert_eq!(
            (top[0].path.as_str(), top[0].kind),
            ("empty", EntryKind::Directory)
        );
        assert_eq!(vault.list("empty").unwrap()[0].path, "empty/inner");
        assert!(vault.list_files().unwrap().is_empty());
    }
    // A file below an explicit directory does not replace its entry.
    a.write_file("empty/inner/file", b"synced").unwrap();
    exchange(&a, &b);
    a.delete_file("empty/inner/file").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert_eq!(vault.list("empty").unwrap()[0].path, "empty/inner");
        assert!(matches!(
            vault.create_directory("empty"),
            Err(Error::AlreadyExists(_))
        ));
    }
    // A directory made only of file paths disappears with its last file.
    a.write_file("implicit/file", b"x").unwrap();
    exchange(&a, &b);
    a.delete_file("implicit/file").unwrap();
    exchange(&a, &b);
    assert!(b.list_directory("implicit").is_err());
    a.remove_empty_directory("empty/inner").unwrap();
    assert!(matches!(
        a.remove_empty_directory("empty/inner"),
        Err(Error::NotFound(_))
    ));
    a.remove_directory("empty").unwrap();
    exchange(&a, &b);
    assert!(a.list("").unwrap().is_empty());
    assert!(b.list("").unwrap().is_empty());
}

#[test]
fn concurrent_mkdir_of_one_path_merges_and_rmdir_removes_every_entry() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.create_directory("shared").unwrap();
    b.create_directory("shared").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        let top = vault.list("").unwrap();
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].conflict_count, 0);
        assert!(vault.conflicts("").unwrap().is_empty());
    }
    a.remove_empty_directory("shared").unwrap();
    exchange(&a, &b);
    assert!(a.list("").unwrap().is_empty());
    assert!(b.list("").unwrap().is_empty());
}

#[test]
fn rename_and_removal_cover_directory_entries() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.create_directory("tree").unwrap();
    a.create_directory("tree/sub").unwrap();
    a.create_directory("tree/sub/leaf").unwrap();
    a.write_file("tree/file", b"f").unwrap();
    exchange(&a, &b);
    a.rename_directory("tree", "moved", false).unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(vault.list_directory("tree").is_err());
        let paths: Vec<_> = vault
            .list_entries()
            .unwrap()
            .into_iter()
            .map(|entry| (entry.path, entry.kind))
            .collect();
        assert_eq!(
            paths,
            [
                ("moved".to_owned(), EntryKind::Directory),
                ("moved/file".to_owned(), EntryKind::File),
                ("moved/sub".to_owned(), EntryKind::Directory),
                ("moved/sub/leaf".to_owned(), EntryKind::Directory),
            ]
        );
    }
    // An empty destination, including an explicit empty directory, is replaced.
    a.create_directory("target").unwrap();
    a.rename_directory("moved", "target", true).unwrap();
    exchange(&a, &b);
    assert_eq!(b.list("target").unwrap().len(), 2);
    a.remove_directory("target").unwrap();
    exchange(&a, &b);
    assert!(a.list("").unwrap().is_empty());
    assert!(b.list("").unwrap().is_empty());
}

#[test]
fn a_live_directory_variant_beats_a_concurrent_tombstone() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.create_directory("old").unwrap();
    exchange(&a, &b);
    a.remove_empty_directory("old").unwrap();
    b.rename_directory("old", "new", false).unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        let top = vault.list("").unwrap();
        assert_eq!(top.len(), 1);
        assert_eq!(
            (top[0].path.as_str(), top[0].kind),
            ("new", EntryKind::Directory)
        );
    }
}

#[test]
fn a_file_and_a_directory_of_the_same_name_coexist() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("a", b"file a").unwrap();
    b.write_file("a/b", b"file a/b").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        let entries = vault.list("").unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].kind, EntryKind::Directory);
        assert_eq!(
            (entries[1].kind, entries[1].conflict_count),
            (EntryKind::File, 1)
        );
        assert_eq!(
            vault.get_entry_info("a").unwrap().kind,
            EntryKind::Directory
        );
        assert_eq!(vault.read_file("a").unwrap(), b"file a");
        assert_eq!(vault.read_file("a/b").unwrap(), b"file a/b");
        assert_eq!(vault.list_files().unwrap().len(), 2);
    }
}

#[test]
fn directory_rename_is_atomic_for_a_peer() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    for index in 0..20 {
        a.write_file(&format!("tree/{index}"), b"x").unwrap();
    }
    exchange(&a, &b);
    let before = a.local_frontier().unwrap();
    a.rename_directory("tree", "renamed", false).unwrap();
    a.flush_pending_records().unwrap();
    let own = a.device_id().unwrap();
    let seq = |frontier: &[cipherfs::core::index::SegmentRef]| {
        frontier
            .iter()
            .find(|segment| segment.device == own)
            .unwrap()
            .seq
    };
    assert_eq!(seq(&a.local_frontier().unwrap()), seq(&before) + 1);
    exchange(&a, &b);
    assert!(b.list("tree").unwrap().is_empty());
    assert_eq!(b.list("renamed").unwrap().len(), 20);
    assert!(matches!(
        a.rename_directory("renamed", "renamed/inside", false),
        Err(Error::InvalidPath(_))
    ));
    a.write_file("occupied/file", b"x").unwrap();
    assert!(matches!(
        a.rename_directory("renamed", "occupied", false),
        Err(Error::AlreadyExists(_))
    ));
    assert!(matches!(
        a.rename_directory("renamed", "occupied", true),
        Err(Error::DirectoryNotEmpty)
    ));
}

#[test]
fn explicit_directories_travel_in_log_replay() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.create_directory("snap").unwrap();
    a.create_directory("snap/empty").unwrap();
    a.write_file("snap/file", b"x").unwrap();
    exchange(&a, &b);
    let shown: Vec<_> = b
        .list_entries()
        .unwrap()
        .into_iter()
        .map(|entry| (entry.path, entry.kind))
        .collect();
    assert_eq!(
        shown,
        [
            ("snap".to_owned(), EntryKind::Directory),
            ("snap/empty".to_owned(), EntryKind::Directory),
            ("snap/file".to_owned(), EntryKind::File),
        ]
    );
}
