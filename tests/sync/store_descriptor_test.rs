//! `cipherfs-store.json`: written into an empty store, shared by the devices
//! of one vault, and checked before any other read or write.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::format::{STORE_DESCRIPTOR_NAME, StoreDescriptor};
use cipherfs::core::{ObjectName, Vault};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStore, ObjectStoreLimits, PutResult, StoreDescriptorStatus,
    SyncEngineError, VaultSyncEngine, store_descriptor_status,
};
use std::path::{Path, PathBuf};

fn store(path: &Path) -> DirectoryObjectStore {
    std::fs::create_dir_all(path).unwrap();
    DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap()
}

/// Every file below `root` except the temporary directory, sorted.
fn files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path != root.join("tmp") {
                    pending.push(path);
                }
            } else {
                found.push(path.strip_prefix(root).unwrap().to_path_buf());
            }
        }
    }
    found.sort();
    found
}

#[test]
fn an_empty_store_receives_the_canonical_descriptor_first() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    let store = store(&path);
    let vault = Vault::create(root.path().join("vault"), "pw").unwrap();
    assert_eq!(
        store_descriptor_status(vault.vault_id().unwrap(), &store),
        StoreDescriptorStatus::Absent
    );
    vault.write_file("a.txt", b"descriptor").unwrap();
    configure_test_store(&vault, &store, false).expect("configure store");
    VaultSyncEngine::new(&vault, &store).synchronize().unwrap();
    let expected = StoreDescriptor::new(vault.vault_id().unwrap(), Default::default()).to_bytes();
    assert_eq!(
        std::fs::read(path.join(STORE_DESCRIPTOR_NAME)).unwrap(),
        expected
    );
    assert_eq!(
        std::str::from_utf8(&expected).unwrap(),
        format!(
            "{{\"format\":\"cipherfs-store\",\"version\":1,\"vault_id\":\"{}\",\
             \"name_encoding\":\"base32-crockford\",\"sequence_shard_chars\":13,\"hash_shard_chars\":1}}\n",
            vault.vault_id().unwrap()
        )
    );
    assert_eq!(
        store_descriptor_status(vault.vault_id().unwrap(), &store),
        StoreDescriptorStatus::Valid {
            name_encoding: "base32-crockford".into(),
            sequence_shard_chars: 13,
            hash_shard_chars: 1,
        }
    );
    // Listing never returns the descriptor, and every listed name parses.
    let page = store.list("", None, 1000).unwrap();
    assert!(!page.entries.is_empty());
    for entry in page.entries {
        assert_ne!(entry.name, STORE_DESCRIPTOR_NAME);
        assert!(ObjectName::parse(&entry.name).is_some(), "{}", entry.name);
    }
    // Every file name on disk is lower case.
    for file in files(&path) {
        let text = file.to_string_lossy().into_owned();
        assert_eq!(text, text.to_ascii_lowercase());
    }
    // A second synchronization keeps the same bytes.
    configure_test_store(&vault, &store, false).expect("configure store");
    VaultSyncEngine::new(&vault, &store).synchronize().unwrap();
    assert_eq!(
        std::fs::read(path.join(STORE_DESCRIPTOR_NAME)).unwrap(),
        expected
    );
}

#[test]
fn devices_of_one_vault_create_the_same_descriptor_concurrently() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    let writer = Vault::create(root.path().join("writer"), "pw").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("second").unwrap();
    let enrollment = writer.enroll_device(&pending.request().unwrap()).unwrap();
    let second = pending
        .complete(
            root.path().join("second"),
            "pw",
            &enrollment,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    let first_store = store(&path);
    let second_store = store(&path);
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            barrier.wait();
            VaultSyncEngine::new(&writer, &first_store).store_id()
        });
        let b = scope.spawn(|| {
            barrier.wait();
            VaultSyncEngine::new(&second, &second_store).store_id()
        });
        a.join().unwrap().unwrap();
        b.join().unwrap().unwrap();
    });
    assert_eq!(
        std::fs::read(path.join(STORE_DESCRIPTOR_NAME)).unwrap(),
        StoreDescriptor::new(writer.vault_id().unwrap(), Default::default()).to_bytes()
    );
    // Writing the same bytes again is a no-op.
    assert_eq!(
        first_store
            .create_descriptor(
                &StoreDescriptor::new(writer.vault_id().unwrap(), Default::default()).to_bytes()
            )
            .unwrap(),
        PutResult::AlreadyPresent
    );
}

#[test]
fn another_vaults_descriptor_is_a_foreign_store() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    let store = store(&path);
    let owner = Vault::create(root.path().join("owner"), "pw").unwrap();
    VaultSyncEngine::new(&owner, &store).synchronize().unwrap();
    let other = Vault::create(root.path().join("other"), "pw").unwrap();
    let before = files(&path);
    assert!(matches!(
        VaultSyncEngine::new(&other, &store).synchronize(),
        Err(SyncEngineError::ForeignStore)
    ));
    assert_eq!(files(&path), before);
    assert_eq!(
        store_descriptor_status(other.vault_id().unwrap(), &store),
        StoreDescriptorStatus::ForeignVault
    );
}

#[test]
fn an_unknown_encoding_or_version_is_refused_without_reads_or_writes() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path().join("vault"), "pw").unwrap();
    vault.write_file("a.txt", b"unchanged").unwrap();
    let good = String::from_utf8(
        StoreDescriptor::new(vault.vault_id().unwrap(), Default::default()).to_bytes(),
    )
    .unwrap();
    for (index, descriptor) in [
        good.replace("base32-crockford", "base64-future"),
        good.replace("\"version\":1", "\"version\":2"),
    ]
    .into_iter()
    .enumerate()
    {
        let path = root.path().join(format!("store-{index}"));
        let store = store(&path);
        std::fs::write(path.join(STORE_DESCRIPTOR_NAME), &descriptor).unwrap();
        let error = VaultSyncEngine::new(&vault, &store)
            .synchronize()
            .unwrap_err();
        assert!(
            matches!(
                error,
                SyncEngineError::Core(cipherfs::core::Error::Unsupported(_))
            ),
            "{error}"
        );
        assert_eq!(files(&path), vec![PathBuf::from(STORE_DESCRIPTOR_NAME)]);
        assert!(matches!(
            store_descriptor_status(vault.vault_id().unwrap(), &store),
            StoreDescriptorStatus::Invalid { .. }
        ));
    }
}

#[test]
fn a_store_with_objects_but_no_descriptor_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    let store = store(&path);
    let vault = Vault::create(root.path().join("vault"), "pw").unwrap();
    // An object written without a descriptor.
    std::fs::create_dir_all(path.join("s")).unwrap();
    std::fs::write(
        path.join("s")
            .join(cipherfs::core::StoreId([1; 16]).to_string()),
        b"",
    )
    .unwrap();
    let before = files(&path);
    let error = VaultSyncEngine::new(&vault, &store)
        .synchronize()
        .unwrap_err();
    assert!(
        error.to_string().contains("no cipherfs-store.json"),
        "{error}"
    );
    assert!(
        matches!(
            error,
            SyncEngineError::Core(cipherfs::core::Error::Corrupted(_))
        ),
        "{error}"
    );
    assert_eq!(files(&path), before);
    // The description files alone do not make a store non-empty.
    let described = root.path().join("described");
    cipherfs::sync::describe_directory_store(&described).unwrap();
    let described_store = store_at(&described);
    VaultSyncEngine::new(&vault, &described_store)
        .synchronize()
        .unwrap();
    assert!(described.join(STORE_DESCRIPTOR_NAME).exists());
}

fn store_at(path: &Path) -> DirectoryObjectStore {
    DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap()
}
