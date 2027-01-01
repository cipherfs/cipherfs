//! Real CLI directory operations share the authenticated core namespace.

use super::{TestVault, assert_failure, assert_output_contains, assert_success};
use cipherfs::core::{EntryKind, Vault};

#[test]
fn cli_empty_directories_survive_reopen_and_list_without_marker_files() {
    let fixture = TestVault::new().unwrap();
    assert_success(&fixture.run(&["mkdir", "--path", "empty"]).unwrap()).unwrap();
    // The leading-slash spelling names the same directory.
    assert_failure(&fixture.run(&["mkdir", "--path", "/empty"]).unwrap()).unwrap();
    let listing = fixture.run(&["list"]).unwrap();
    assert_success(&listing).unwrap();
    assert_output_contains(&listing, "empty").unwrap();
    {
        let vault = Vault::open(&fixture.path, &fixture.password).unwrap();
        assert_eq!(
            vault.get_entry_info("empty").unwrap().kind,
            EntryKind::Directory
        );
        assert!(vault.list_files().unwrap().is_empty());
    }
    assert_success(&fixture.run(&["rmdir", "--path", "/empty"]).unwrap()).unwrap();
    let vault = Vault::open(&fixture.path, &fixture.password).unwrap();
    assert!(vault.get_entry_info("empty").is_err());
}

#[test]
fn cli_move_directory_preserves_every_automatic_storage_class() {
    let fixture = TestVault::new().unwrap();
    {
        let vault = Vault::open(&fixture.path, &fixture.password).unwrap();
        for size_bytes in [0, 4095, 4096, 65536, 65537] {
            vault
                .write_file(&format!("tree/file-{size_bytes}"), &vec![0x53; size_bytes])
                .unwrap();
        }
        vault.create_directory("tree/empty").unwrap();
    }
    assert_success(
        &fixture
            .run(&["move", "--source", "tree", "--target", "moved"])
            .unwrap(),
    )
    .unwrap();
    let vault = Vault::open(&fixture.path, &fixture.password).unwrap();
    assert!(!vault.exists("tree").unwrap());
    for size_bytes in [0, 4095, 4096, 65536, 65537] {
        assert_eq!(
            vault
                .read_file(&format!("moved/file-{size_bytes}"))
                .unwrap(),
            vec![0x53; size_bytes]
        );
    }
    assert_eq!(
        vault.get_entry_info("moved/empty").unwrap().kind,
        EntryKind::Directory
    );
}

#[test]
fn cli_directory_failures_preserve_nonempty_sources_and_existing_destinations() {
    let fixture = TestVault::new().unwrap();
    {
        let vault = Vault::open(&fixture.path, &fixture.password).unwrap();
        vault.write_file("tree/document", b"preserved").unwrap();
        vault.create_directory("target").unwrap();
    }
    // rmdir refuses a non-empty directory; `delete` would move its files to the trash.
    for arguments in [
        vec!["rmdir", "--path", "tree"],
        vec!["move", "--source", "tree", "--target", "target"],
        vec!["copy", "--source", "tree", "--target", "copied"],
    ] {
        assert_failure(&fixture.run(&arguments).unwrap()).unwrap();
    }
    let vault = Vault::open(&fixture.path, &fixture.password).unwrap();
    assert_eq!(vault.read_file("tree/document").unwrap(), b"preserved");
    assert_eq!(
        vault.get_entry_info("target").unwrap().kind,
        EntryKind::Directory
    );
    assert!(!vault.exists("copied").unwrap());
}

#[cfg(feature = "sync")]
#[test]
fn cli_empty_directories_synchronize() {
    let first = TestVault::new().unwrap();
    let second = first.create_replica().unwrap();
    let remote = tempfile::tempdir().unwrap();
    assert_success(&first.run(&["mkdir", "--path", "empty"]).unwrap()).unwrap();
    for client in [&first, &second, &second] {
        assert_success(
            &client
                .run(&[
                    "sync",
                    "directory",
                    "--store-dir",
                    remote.path().to_str().unwrap(),
                ])
                .unwrap(),
        )
        .unwrap();
    }
    let vault = Vault::open(&second.path, &second.password).unwrap();
    assert_eq!(
        vault.get_entry_info("empty").unwrap().kind,
        EntryKind::Directory
    );
    assert!(vault.list_files().unwrap().is_empty());
    // Both devices' logs; the directory entry travelled in the first device's.
    assert_eq!(vault.local_frontier().unwrap().len(), 2);
    let entries = vault.list_entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "empty");
}
