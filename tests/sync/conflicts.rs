//! Conflict content is readable and resolutions converge through a store.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::{Clock, ConflictKind, Vault};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine, register_store_content_source,
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn settle(vaults: &[&Vault], store: &DirectoryObjectStore) {
    for _ in 0..8 {
        let mut changes = 0;
        for vault in vaults {
            // Settling explicitly waits for every author's pending originals.
            vault.flush_pending_records().unwrap();
            configure_test_store(&vault, store, false).unwrap();
            let report = VaultSyncEngine::new(vault, store).synchronize().unwrap();
            changes += report.uploaded_segments + report.applied_segments;
        }
        if changes == 0 {
            return;
        }
    }
    panic!("Store sync did not settle");
}

#[test]
fn concurrent_heads_are_readable_and_resolution_reaches_devices_that_only_share_a_store() {
    let root = tempfile::tempdir().unwrap();
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path).unwrap();
    let store =
        Arc::new(DirectoryObjectStore::open(store_path, ObjectStoreLimits::default()).unwrap());
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.path().join("b"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    for vault in [&a, &b] {
        register_store_content_source(vault, store.clone()).unwrap();
    }
    a.write_file("shared", b"base").unwrap();
    settle(&[&a, &b], &store);
    a.write_file("shared", b"edit a").unwrap();
    b.write_file("shared", b"edit b").unwrap();
    a.write_file("same", b"created a").unwrap();
    b.write_file("same", b"created b").unwrap();
    settle(&[&a, &b], &store);
    assert_eq!(a.conflicts("").unwrap(), b.conflicts("").unwrap());
    for vault in [&a, &b] {
        let conflicts = vault.conflicts("").unwrap();
        assert_eq!(conflicts.len(), 2);
        for conflict in conflicts {
            assert_eq!(conflict.heads.len(), 2);
            assert_eq!(
                conflict.kind,
                if conflict.path == "same" {
                    ConflictKind::Path
                } else {
                    ConflictKind::Version
                }
            );
            let mut contents = Vec::new();
            for head in conflict.heads {
                let mut bytes = Vec::new();
                vault
                    .read_head_to_writer(&conflict.path, &head.version, &mut bytes)
                    .unwrap();
                contents.push(bytes);
            }
            contents.sort();
            assert_eq!(
                contents,
                if conflict.path == "same" {
                    vec![b"created a".to_vec(), b"created b".to_vec()]
                } else {
                    vec![b"edit a".to_vec(), b"edit b".to_vec()]
                }
            );
        }
    }
    let keep = a.head("same").unwrap().heads[1].version;
    a.resolve_conflict("same", &keep).unwrap();
    b.write_file("shared", b"merged").unwrap();
    settle(&[&a, &b], &store);
    for vault in [&a, &b] {
        assert!(vault.conflicts("").unwrap().is_empty());
        assert_eq!(vault.read_file("shared").unwrap(), b"merged");
        assert!(
            vault
                .file_history("same")
                .unwrap()
                .iter()
                .any(|version| version.version == keep && !version.is_head)
        );
    }
}

#[test]
fn a_low_clock_move_chain_and_newer_edit_converge_at_the_final_path_through_a_store() {
    let root = tempfile::tempdir().unwrap();
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path).unwrap();
    let store =
        Arc::new(DirectoryObjectStore::open(store_path, ObjectStoreLimits::default()).unwrap());
    let creator = Vault::create_with_clock(
        root.path().join("creator"),
        "password",
        Arc::new(TestClock(AtomicU64::new(5000))),
    )
    .unwrap();
    let enroll = |name: &str| {
        let pending = cipherfs::core::vault::PendingDevice::new(name).unwrap();
        let bundle = creator.enroll_device(&pending.request().unwrap()).unwrap();
        pending
            .complete(
                root.path().join(name),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap()
    };
    let mover = enroll("mover");
    let editor = enroll("editor");
    creator.write_file("a", b"base").unwrap();
    let original = creator.head("a").unwrap();
    let move_clock = Arc::new(TestClock(AtomicU64::new(1000)));
    mover.set_clock(move_clock.clone()).unwrap();
    editor
        .set_clock(Arc::new(TestClock(AtomicU64::new(3000))))
        .unwrap();
    for vault in [&creator, &mover, &editor] {
        register_store_content_source(vault, store.clone()).unwrap();
    }
    settle(&[&creator, &mover, &editor], &store);
    mover.move_file("a", "middle").unwrap();
    let middle = mover.head("middle").unwrap().version;
    settle(&[&mover, &editor], &store);
    move_clock.0.store(2000, Ordering::SeqCst);
    mover.move_file("middle", "final").unwrap();
    let moved = mover.head("final").unwrap().version;
    editor.write_file("middle", b"edited").unwrap();
    let edited = editor.head("middle").unwrap().version;
    settle(&[&editor, &mover], &store);
    assert_eq!(mover.conflicts("").unwrap(), editor.conflicts("").unwrap());
    for vault in [&mover, &editor] {
        let files = vault.list("").unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "final");
        assert!(!vault.exists("a").unwrap());
        assert!(!vault.exists("middle").unwrap());
        assert_eq!(vault.read_file("final").unwrap(), b"edited");
        let head = vault.head("final").unwrap();
        assert_eq!(head.file, original.file);
        assert_eq!(head.version, edited);
        assert_eq!(head.heads.len(), 2);
        for (version, expected) in [(moved, b"base".as_slice()), (edited, b"edited".as_slice())] {
            assert!(head.heads.iter().any(|head| head.version == version));
            let mut content = Vec::new();
            vault
                .read_head_to_writer("final", &version, &mut content)
                .unwrap();
            assert_eq!(content, expected);
        }
        let history = vault.file_history("final").unwrap();
        assert_eq!(history.len(), 4);
        for version in [original.version, middle, moved, edited] {
            assert!(
                history
                    .iter()
                    .any(|info| info.version == version && info.file == original.file)
            );
        }
        assert_eq!(vault.version_info(&original.version).unwrap().time_ms, 5000);
        assert_eq!(vault.version_info(&middle).unwrap().time_ms, 1000);
        assert_eq!(vault.version_info(&moved).unwrap().time_ms, 2000);
        assert_eq!(vault.version_info(&edited).unwrap().time_ms, 3000);
    }
    editor.write_file("final", b"resolved").unwrap();
    settle(&[&mover, &editor], &store);
    for vault in [&mover, &editor] {
        assert_eq!(vault.head("final").unwrap().file, original.file);
        assert_eq!(vault.read_file("final").unwrap(), b"resolved");
        assert!(vault.conflicts("").unwrap().is_empty());
        let resolved = vault
            .version_info(&vault.head("final").unwrap().version)
            .unwrap();
        assert_eq!(resolved.parents.len(), 2);
        assert!(resolved.parents.contains(&moved));
        assert!(resolved.parents.contains(&edited));
    }
}
