//! Conditional copies and replacing moves publish exactly one segment each.
#![allow(clippy::unwrap_used)]

use cipherfs::core::{Error, Vault};

/// Segments in this (single-device) vault's log.
fn history(vault: &Vault) -> u64 {
    vault.local_frontier().unwrap()[0].seq
}

#[test]
fn conditional_overwrite_preserves_old_api_semantics_and_reopenable_history() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "password").unwrap();
    let mut options = vault.write_options().unwrap();
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options).unwrap();
    for size_bytes in [0, 4096 - 1, 4096, 65536, 65536 + 1, 2 * 1024 * 1024 + 1] {
        let source = format!("/source-{size_bytes}");
        let target = format!("/target-{size_bytes}");
        let content: Vec<_> = (0..size_bytes).map(|index| (index % 251) as u8).collect();
        vault.write_file(&source, &content).unwrap();
        vault.write_file(&target, b"old target").unwrap();
        let before = history(&vault);
        assert!(matches!(
            vault.copy_file_with_overwrite(&source, &target, false),
            Err(Error::AlreadyExists(_))
        ));
        assert!(matches!(
            vault.move_file_with_overwrite(&source, &target, false),
            Err(Error::AlreadyExists(_))
        ));
        assert!(matches!(
            vault.move_file(&source, &target),
            Err(Error::AlreadyExists(_))
        ));
        assert_eq!(vault.read_file(&source).unwrap(), content);
        assert_eq!(vault.read_file(&target).unwrap(), b"old target");
        assert_eq!(history(&vault), before);
        vault.copy_file(&source, &target).unwrap();
        assert_eq!(vault.read_file(&target).unwrap(), content);
        assert_eq!(history(&vault), before + 1);
        vault.write_file(&target, b"new previous target").unwrap();
        vault
            .move_file_with_overwrite(&source, &target, true)
            .unwrap();
        assert!(!vault.exists(&source).unwrap());
        assert_eq!(vault.read_file(&target).unwrap(), content);
        // One segment carries the destination tombstone and the move.
        assert_eq!(history(&vault), before + 3);
    }
    let records = history(&vault);
    drop(vault);
    let reopened = Vault::open(&path, "password").unwrap();
    assert_eq!(history(&reopened), records);
    for size_bytes in [0, 4096 - 1, 4096, 65536, 65536 + 1, 2 * 1024 * 1024 + 1] {
        assert!(!reopened.exists(&format!("/source-{size_bytes}")).unwrap());
        assert_eq!(
            reopened
                .get_file_info(&format!("/target-{size_bytes}"))
                .unwrap()
                .size,
            size_bytes as u64
        );
    }
}
