//! Files have stable identities; paths are attributes of versions.
#![allow(clippy::unwrap_used)]

mod common;
use common::{device, exchange, second_device};

#[test]
fn concurrent_move_and_edit_follow_the_file_without_resurrecting_the_old_path() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("drafts/report.txt", b"v1").unwrap();
    exchange(&a, &b);
    let file = a.get_file_info("drafts/report.txt").unwrap().file;
    a.move_file("drafts/report.txt", "final/report.txt")
        .unwrap();
    b.write_file("drafts/report.txt", b"v2 from b").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(!vault.exists("drafts/report.txt").unwrap());
        assert!(vault.list("drafts").unwrap().is_empty());
        let info = vault.get_file_info("final/report.txt").unwrap();
        assert_eq!(info.file, file);
        // The edit changed content, the move changed the path: both apply.
        assert_eq!(vault.read_file("final/report.txt").unwrap(), b"v2 from b");
        assert_eq!(info.heads.len(), 2);
        assert!(vault.list_trash("").unwrap().is_empty());
    }
}

#[test]
fn concurrent_directory_rename_and_edit_inside_follow_the_files() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("project/src/main.rs", b"fn main() {}")
        .unwrap();
    a.write_file("project/README", b"readme").unwrap();
    exchange(&a, &b);
    a.rename_directory("project", "renamed", false).unwrap();
    b.write_file("project/src/main.rs", b"fn main() { edit(); }")
        .unwrap();
    b.write_file("project/new-file", b"created concurrently")
        .unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert_eq!(
            vault.read_file("renamed/src/main.rs").unwrap(),
            b"fn main() { edit(); }"
        );
        assert_eq!(vault.read_file("renamed/README").unwrap(), b"readme");
        assert!(!vault.exists("project/src/main.rs").unwrap());
        // A file created concurrently under the old name was never moved.
        assert_eq!(
            vault.read_file("project/new-file").unwrap(),
            b"created concurrently"
        );
    }
}

#[test]
fn moves_and_renames_create_no_history_or_trash_entries_at_the_old_path() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "a");
    vault.write_file("a.txt", b"content").unwrap();
    vault.move_file("a.txt", "b.txt").unwrap();
    vault.write_file("dir/x", b"x").unwrap();
    vault.rename_directory("dir", "moved", false).unwrap();
    assert!(vault.list_trash("").unwrap().is_empty());
    assert!(vault.file_history("a.txt").is_err());
    assert!(vault.file_history("dir/x").is_err());
    let history = vault.file_history("b.txt").unwrap();
    assert!(history.iter().all(|version| !version.is_tombstone));
    assert_eq!(history[0].path, "b.txt");
}

#[test]
fn concurrent_delete_and_move_keeps_the_moved_file() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("x", b"keep me").unwrap();
    exchange(&a, &b);
    a.delete_file("x").unwrap();
    b.move_file("x", "y").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(!vault.exists("x").unwrap());
        assert_eq!(vault.read_file("y").unwrap(), b"keep me");
    }
}

#[test]
fn identities_and_views_converge_after_reopen() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("one", b"1").unwrap();
    b.write_file("two", b"2").unwrap();
    exchange(&a, &b);
    assert_eq!(a.list_entries().unwrap(), b.list_entries().unwrap());
    drop(b);
    let b = cipherfs::core::Vault::open(root.path().join("b"), "password").unwrap();
    assert_eq!(a.list_entries().unwrap(), b.list_entries().unwrap());
    assert_eq!(a.members().unwrap().len(), 2);
    assert_eq!(b.members().unwrap().len(), 2);
}
