//! Several devices write to one dumb directory store at once and converge,
//! exchanging content only through the store.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::Vault;
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine, register_store_content_source,
};
use std::sync::{Arc, Barrier};

#[test]
fn three_devices_write_concurrently_without_locks_and_converge() {
    let root = tempfile::tempdir().unwrap();
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path).unwrap();
    let first = Arc::new(Vault::create(root.path().join("d0"), "password").unwrap());
    let vaults: Vec<Arc<Vault>> = std::iter::once(first.clone())
        .chain((1..3).map(|index| {
            Arc::new(
                {
                    let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
                    pending
                        .request()
                        .and_then(|request| (&first).enroll_device(&request))
                        .and_then(|bundle| {
                            pending.complete(
                                root.path().join(format!("d{index}")),
                                "password",
                                &bundle,
                                cipherfs::core::LogicalArtifactLimits::default(),
                            )
                        })
                }
                .unwrap(),
            )
        }))
        .collect();
    let barrier = Arc::new(Barrier::new(vaults.len()));
    let threads: Vec<_> = vaults
        .iter()
        .enumerate()
        .map(|(index, vault)| {
            let vault = vault.clone();
            let barrier = barrier.clone();
            let store_path = store_path.clone();
            std::thread::spawn(move || {
                // Each device opens its own handle on the shared folder.
                // Content arrives only through the store.
                let store = Arc::new(
                    DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default()).unwrap(),
                );
                register_store_content_source(&vault, store.clone()).unwrap();
                barrier.wait();
                for round in 0..5 {
                    vault
                        .write_file(
                            &format!("device-{index}/file-{round}"),
                            format!("{index}:{round}").as_bytes(),
                        )
                        .unwrap();
                    vault
                        .write_file(
                            "shared.txt",
                            format!("written by {index} in round {round}").as_bytes(),
                        )
                        .unwrap();
                    configure_test_store(&vault, store.as_ref(), false).expect("configure store");
                    VaultSyncEngine::new(&vault, store.as_ref())
                        .synchronize()
                        .unwrap();
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    // Quiet rounds let every device see everything the others published,
    // including the sync positions those rounds publish, until nothing moves.
    let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default()).unwrap();
    let mut settled = false;
    for _ in 0..6 {
        let mut moved = 0;
        for vault in &vaults {
            // A sync position alone no longer forces the local tail out on import.
            vault.flush_pending_records().unwrap();
            configure_test_store(&vault, &store, false).expect("configure store");
            let report = VaultSyncEngine::new(vault, &store).synchronize().unwrap();
            moved += report.uploaded_segments + report.applied_segments;
        }
        if moved == 0 {
            settled = true;
            break;
        }
    }
    assert!(settled, "positions keep changing without new writes");
    let expected = vaults[0].list_entries().unwrap();
    assert_eq!(vaults[0].list_files().unwrap().len(), 16);
    let shared = vaults[0].get_file_info("shared.txt").unwrap();
    for vault in &vaults {
        assert_eq!(vault.list_entries().unwrap(), expected);
        assert_eq!(
            vault.local_frontier().unwrap(),
            vaults[0].local_frontier().unwrap()
        );
        let info = vault.get_file_info("shared.txt").unwrap();
        assert_eq!(info.version, shared.version);
        assert_eq!(info.heads.len(), shared.heads.len());
        assert_eq!(
            vault.read_file("shared.txt").unwrap(),
            vaults[0].read_file("shared.txt").unwrap()
        );
        for index in 0..3 {
            assert_eq!(
                vault.read_file(&format!("device-{index}/file-4")).unwrap(),
                format!("{index}:4").as_bytes()
            );
        }
        assert_eq!(vault.members().unwrap().len(), 3);
        assert_eq!(vault.unpublished_count().unwrap(), 0);
    }
    // No lock files or mutable heads exist in the store.
    let names: Vec<_> = std::fs::read_dir(&store_path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let mut names = names;
    names.sort();
    // The descriptor is the only root file, written once with fixed bytes.
    assert_eq!(names, ["cipherfs-store.json", "i", "p", "s", "tmp"]);
}
