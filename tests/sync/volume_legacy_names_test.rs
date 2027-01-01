//! Volume maintenance retains names the ordinary directory reader ignores.
#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::{
    Vault,
    storage::{StoreConfig, StoreLocation, VolumeConfig},
};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectName, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
    open_store_for_vault,
    volumes::{
        add_volume, convert_directory_store, rebuild_volume_map, repair_volume_store,
        set_volume_copies,
    },
};
use std::{collections::BTreeMap, path::Path};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn settle(vault: &Vault, store: &dyn ObjectStore) -> TestResult {
    let original = vault.write_options()?;
    let mut immediate = original.clone();
    immediate.publisher.publish_window_ms = 0;
    vault.set_write_options(immediate)?;
    vault.flush_pending_records()?;
    let result = (|| {
        let mut last = None;
        for _ in 0..64 {
            configure_test_store(&vault, store, false)?;
            let r = VaultSyncEngine::new(vault, store).synchronize()?;
            if r.uploaded_packs == 0
                && r.uploaded_segments == 0
                && r.applied_segments == 0
                && r.waiting_for_content_segments == 0
                && !r.position_published
            {
                return Ok(());
            }
            last = Some(r);
        }
        Err(format!("not idle: {last:?}").into())
    })();
    vault.set_write_options(original)?;
    result
}

fn unsharded(name: ObjectName) -> String {
    let text = name.to_string();
    let parts: Vec<_> = text.split('/').collect();
    assert_eq!(parts.len(), 4);
    format!("{}/{}/{}", parts[0], parts[1], parts[3])
}

fn write_raw(root: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = root.join(name);
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("object parent missing"))?;
    std::fs::create_dir_all(parent)?;
    std::fs::write(path, bytes)
}

#[test]
fn conversion_sync_and_maintenance_preserve_ignored_names_across_pages() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let first = root.join("first");
    let second = root.join("second");
    std::fs::create_dir(&first)?;
    std::fs::create_dir(&second)?;
    let vault = Vault::create(root.join("vault"), "public fixture password")?;
    let directory = DirectoryObjectStore::open(&first, ObjectStoreLimits::default())?;
    vault.write_file("proof", b"current supported content")?;
    let id = VaultSyncEngine::new(&vault, &directory).store_id()?;
    settle(&vault, &directory)?;
    vault.add_store(StoreConfig::new(
        id,
        StoreLocation::Directory {
            path: first.clone(),
            cloud_folder: false,
        },
    ))?;

    let bytes = b"public retained metadata bytes";
    let hash = *blake3::hash(bytes).as_bytes();
    let mut ignored = BTreeMap::new();
    // More than one metadata page, including a page without any current name.
    for seq in 1..=129 {
        let name = unsharded(ObjectName::AuditSegment {
            device: vault.device_id()?,
            seq,
            hash,
            len: bytes.len() as u64,
        });
        assert!(ObjectName::parse_checked(&name).is_err());
        ignored.insert(name, bytes.as_slice());
    }
    let old_pack = unsharded(ObjectName::Pack {
        owner: vault.device_id()?,
        slot: 1,
        hash,
        len: bytes.len() as u64,
    });
    ignored.insert(old_pack, bytes.as_slice());
    ignored.insert("future/object".into(), bytes.as_slice());
    for (name, bytes) in &ignored {
        write_raw(&first, name, bytes)?;
    }
    let canonical = ObjectName::AuditSegment {
        device: vault.device_id()?,
        seq: 200,
        hash,
        len: bytes.len() as u64,
    };
    directory.put(&canonical, &mut bytes.as_slice())?;
    // These same retained entries already work with the directory transport.
    settle(&vault, &directory)?;
    convert_directory_store(&vault, id)?;
    let store = open_store_for_vault(&vault, &vault.stores()?[0].location)?;
    settle(&vault, store.as_ref())?;
    assert!(repair_volume_store(&vault, id)?.complete);
    // The host disk may have less than the volume reserve; this case tests
    // unsupported names, so give the new replica a deterministic capacity.
    let second_volume = VolumeConfig::new(second.clone());
    cipherfs::sync::volumes::set_volume_capacity_for_testing(
        &second_volume.path,
        Some(64 * 1024 * 1024),
    )
    .unwrap();
    assert!(add_volume(&vault, id, second_volume)?.complete);
    let copies = set_volume_copies(&vault, id, 2)?;
    assert!(copies.complete, "{copies:?}");
    assert!(rebuild_volume_map(&vault, id)?.complete);
    assert!(repair_volume_store(&vault, id)?.complete);
    assert!(set_volume_copies(&vault, id, 1)?.complete);
    for (name, bytes) in ignored {
        assert_eq!(std::fs::read(first.join(&name))?, bytes);
        assert!(
            !second.join(name).exists(),
            "unsupported names are retained, not reinterpreted"
        );
    }
    assert_eq!(std::fs::read(second.join(canonical.to_string()))?, bytes);
    assert_eq!(vault.read_file("proof")?, b"current supported content");
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn repair_still_rejects_corrupted_supported_metadata() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let disk = root.join("disk");
    std::fs::create_dir(&disk)?;
    let vault = Vault::create(root.join("vault"), "public fixture password")?;
    let directory = DirectoryObjectStore::open(&disk, ObjectStoreLimits::default())?;
    let id = VaultSyncEngine::new(&vault, &directory).store_id()?;
    vault.add_store(StoreConfig::new(
        id,
        StoreLocation::Directory {
            path: disk.clone(),
            cloud_folder: false,
        },
    ))?;
    convert_directory_store(&vault, id)?;
    let bytes = b"canonical metadata";
    let name = ObjectName::AuditSegment {
        device: vault.device_id()?,
        seq: 1,
        hash: *blake3::hash(bytes).as_bytes(),
        len: bytes.len() as u64,
    };
    write_raw(&disk, &unsharded(name), bytes)?;
    write_raw(&disk, &name.to_string(), &vec![0; bytes.len()])?;
    assert!(repair_volume_store(&vault, id).is_err());
    assert_eq!(std::fs::read(disk.join(unsharded(name)))?, bytes);
    assert_eq!(
        std::fs::read(disk.join(name.to_string()))?,
        vec![0; bytes.len()]
    );
    assert!(
        disk.join(name.to_string()).exists(),
        "failed verification preserves the object"
    );
    Ok(())
}

#[test]
fn an_unsupported_store_descriptor_prevents_legacy_alias_writes() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let disk = root.join("disk");
    std::fs::create_dir(&disk)?;
    let vault = Vault::create(root.join("vault"), "public fixture password")?;
    let directory = DirectoryObjectStore::open(&disk, ObjectStoreLimits::default())?;
    let id = VaultSyncEngine::new(&vault, &directory).store_id()?;
    vault.add_store(StoreConfig::new(
        id,
        StoreLocation::Directory {
            path: disk.clone(),
            cloud_folder: false,
        },
    ))?;
    convert_directory_store(&vault, id)?;
    let bytes = b"public old metadata";
    let name = ObjectName::AuditSegment {
        device: vault.device_id()?,
        seq: 1,
        hash: *blake3::hash(bytes).as_bytes(),
        len: bytes.len() as u64,
    };
    write_raw(&disk, &unsharded(name), bytes)?;
    std::fs::write(disk.join("cipherfs-store.json"), br#"{"version":99}"#)?;
    let store = open_store_for_vault(&vault, &vault.stores()?[0].location)?;
    assert!(
        VaultSyncEngine::new(&vault, store.as_ref())
            .synchronize()
            .is_err()
    );
    assert!(
        !disk.join(name.to_string()).exists(),
        "unsupported descriptors forbid alias publication"
    );
    assert_eq!(std::fs::read(disk.join(unsharded(name)))?, bytes);
    Ok(())
}
