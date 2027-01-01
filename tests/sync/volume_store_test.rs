//! Volume conversion preserves the existing directory store byte for byte.

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

#[path = "support/recovery_originals.rs"]
mod recovery_originals;

use cipherfs::core::{Vault, storage::StoreConfig, storage::StoreLocation};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine, open_store_for_vault,
    volumes::convert_directory_store, volumes::read_volume_descriptor,
};
use std::{collections::BTreeMap, path::Path};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn sole_volume_uses_implicit_routing_and_still_requires_physical_delivery() -> TestResult {
    use cipherfs::core::{index::Role, storage::VolumeConfig};
    use cipherfs::sync::volumes::{add_volume_store, rebuild_volume_map};
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let vault = Vault::create(root.join("vault"), "password")?;
    vault.set_role(Role::Partial)?;
    let disk = root.join("disk");
    std::fs::create_dir(&disk)?;
    let config = add_volume_store(
        &vault,
        vec![VolumeConfig::new(disk.clone())],
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let store = open_store_for_vault(&vault, &config.location)?;
    let bytes = vec![42; 48 * 1024];
    vault.write_file("body", &bytes)?;
    let file = vault.head("body")?.file;
    configure_test_store(&vault, store.as_ref(), false)?;
    let engine = VaultSyncEngine::new(&vault, store.as_ref()).with_publication_barrier(true);

    let offline = root.join("offline");
    std::fs::rename(&disk, &offline)?;
    assert!(engine.synchronize().is_err());
    assert_eq!(vault.volume_placement(config.id, file)?, None);

    std::fs::rename(&offline, &disk)?;
    let mut uploaded_packs = 0;
    for _ in 0..16 {
        let report = engine.synchronize()?;
        uploaded_packs += report.uploaded_packs;
        if report.uploaded_segments == 0
            && report.uploaded_packs == 0
            && report.waiting_for_content_segments == 0
            && !report.position_published
        {
            break;
        }
    }
    assert!(uploaded_packs > 0);
    let report = rebuild_volume_map(&vault, config.id)?;
    assert!(report.complete, "{report:?}");
    assert_eq!(report.checked_files_count, 1);
    assert_eq!(report.changed_placements_count, 0);
    assert_eq!(vault.volume_placement(config.id, file)?, None);
    Ok(())
}

#[test]
fn group_keeps_equivalent_store_descriptor_bytes_on_each_volume() -> TestResult {
    use cipherfs::core::storage::VolumeConfig;
    use cipherfs::sync::{ObjectStore, volumes::add_volume_store};
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let vault = Vault::create(root.join("vault"), "password")?;
    let paths = [root.join("first"), root.join("second")];
    for path in &paths {
        std::fs::create_dir(path)?;
    }
    let config = add_volume_store(
        &vault,
        paths.iter().cloned().map(VolumeConfig::new).collect(),
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let descriptor_path = paths[1].join("cipherfs-store.json");
    let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(&descriptor_path)?)?;
    value
        .as_object_mut()
        .ok_or("not a descriptor object")?
        .insert("future".into(), serde_json::json!({"field": true}));
    let altered = serde_json::to_vec_pretty(&value)?;
    std::fs::write(&descriptor_path, &altered)?;
    let group = cipherfs::sync::volumes::VolumeGroupStore::open(&config.location)?;
    assert!(group.read_descriptor()?.is_some());
    group.reconcile_volume_metadata()?;
    assert_eq!(std::fs::read(&descriptor_path)?, altered);
    Ok(())
}

fn files(root: &Path) -> std::io::Result<BTreeMap<std::path::PathBuf, Vec<u8>>> {
    let mut result = BTreeMap::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            for (name, bytes) in files(&entry.path())? {
                result.insert(Path::new(&entry.file_name()).join(name), bytes);
            }
        } else {
            result.insert(entry.file_name().into(), std::fs::read(entry.path())?);
        }
    }
    Ok(result)
}

#[test]
fn conversion_adds_only_descriptor_and_preserves_read_write_reopen_and_fsck() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let path = root.join("objects");
    std::fs::create_dir(&path)?;
    let vault_path = root.join("vault");
    let vault = Vault::create(&vault_path, "password")?;
    let directory = DirectoryObjectStore::open(&path, ObjectStoreLimits::default())?;
    // Configured from the start: what it holds was uploaded to a known store.
    configure_test_store(&vault, &directory, false)?;
    vault.write_file("before", b"existing directory content")?;
    VaultSyncEngine::new(&vault, &directory).synchronize()?;
    let id = VaultSyncEngine::new(&vault, &directory).store_id()?;
    vault.add_store(StoreConfig::new(
        id,
        StoreLocation::Directory {
            path: path.clone(),
            cloud_folder: false,
        },
    ))?;
    let before = files(&path)?;
    let descriptor = convert_directory_store(&vault, id)?;
    assert_eq!(descriptor.copies, 1);
    assert_eq!(descriptor.vault_id, vault.vault_id()?);
    assert_eq!(descriptor.store_id, id);
    assert_eq!(descriptor.volumes.len(), 1);
    assert_eq!(descriptor.volumes[0].volume_id, descriptor.volume_id);
    assert!(!descriptor.volumes[0].detached);
    let mut after = files(&path)?;
    assert!(after.remove(Path::new("cipherfs-volume.json")).is_some());
    assert_eq!(after, before);
    // Retrying after an interrupted configuration update reuses the identity.
    assert_eq!(convert_directory_store(&vault, id)?, descriptor);
    assert_eq!(read_volume_descriptor(&path)?, Some(descriptor));
    let configured = vault.stores()?;
    assert!(
        matches!(&configured[0].location, StoreLocation::Volumes { copies: 1, volumes } if volumes.len() == 1)
    );
    // Model a disk independently of this host filesystem's actual free-space reserve.
    if let StoreLocation::Volumes { volumes, .. } = &configured[0].location {
        cipherfs::sync::volumes::set_volume_capacity_for_testing(
            &volumes[0].path,
            Some(1024 * 1024 * 1024),
        )
        .unwrap();
    }
    vault.add_store(configured[0].clone())?;
    let store = open_store_for_vault(&vault, &configured[0].location)?;
    vault.write_file("after", b"volume content")?;
    configure_test_store(&vault, store.as_ref(), false)?;
    VaultSyncEngine::new(&vault, store.as_ref()).synchronize()?;
    assert_eq!(vault.read_file("before")?, b"existing directory content");
    vault.fsck(true)?;
    vault.close()?;
    let reopened = Vault::open(&vault_path, "password")?;
    assert_eq!(reopened.stores()?, configured);
    assert_eq!(reopened.read_file("after")?, b"volume content");
    reopened.fsck(true)?;
    Ok(())
}

#[test]
fn conversion_rejects_foreign_descriptor_without_changing_configuration() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let path = root.join("objects");
    std::fs::create_dir(&path)?;
    let a = Vault::create(root.join("a"), "password")?;
    let b = Vault::create(root.join("b"), "password")?;
    let directory = DirectoryObjectStore::open(&path, ObjectStoreLimits::default())?;
    let id = VaultSyncEngine::new(&a, &directory).store_id()?;
    b.add_store(StoreConfig::new(
        id,
        StoreLocation::Directory {
            path,
            cloud_folder: false,
        },
    ))?;
    let before = b.stores()?;
    assert!(convert_directory_store(&b, id).is_err());
    assert_eq!(b.stores()?, before);
    Ok(())
}

#[test]
fn six_volume_registration_uses_one_store_identity_and_reports_absent_disks() -> TestResult {
    use cipherfs::core::storage::VolumeConfig;
    use cipherfs::sync::{
        Fetch, ObjectName, ObjectStore, PutResult,
        volumes::{add_volume_store, volume_status},
    };
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let vault = Vault::create(root.join("vault"), "password")?;
    let volumes = (0..6)
        .map(|number| {
            let path = root.join(format!("disk{number}"));
            std::fs::create_dir(&path)?;
            Ok(VolumeConfig::new(path))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    let config = add_volume_store(
        &vault,
        volumes.clone(),
        2,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let statuses = volume_status(&vault, config.id)?;
    assert_eq!(statuses.len(), 6);
    let mut ids = std::collections::BTreeSet::new();
    for status in &statuses {
        assert!(status.online && status.error.is_none());
        let descriptor = status.descriptor.as_ref().ok_or("Missing descriptor")?;
        assert_eq!(descriptor.store_id, config.id);
        assert_eq!(descriptor.copies, 2);
        assert!(ids.insert(descriptor.volume_id));
        let directory = DirectoryObjectStore::open(&status.path, ObjectStoreLimits::default())?;
        assert_eq!(
            VaultSyncEngine::new(&vault, &directory).store_id()?,
            config.id
        );
    }
    // Retry registration after a process exits before saving local settings.
    assert!(vault.remove_store(&config.id)?);
    assert_eq!(
        add_volume_store(&vault, volumes.clone(), 2, config.name_encoding)?,
        config
    );
    let group = open_store_for_vault(&vault, &config.location)?;
    assert_eq!(
        group.list("", None, 1000)?.entries.len(),
        1,
        "Only the store marker is an object"
    );
    assert_eq!(
        group.put(&ObjectName::Store(config.id), &mut std::io::empty())?,
        PutResult::AlreadyPresent
    );
    assert!(group.list("", None, 0).is_err());
    let payload = b"volume deletion probe";
    let disposable = ObjectName::pack(cipherfs::core::DeviceId([37; 32]), 1, payload)?;
    let probe_store = DirectoryObjectStore::open(&volumes[1].path, ObjectStoreLimits::default())?;
    probe_store.put(&disposable, &mut payload.as_slice())?;
    std::fs::rename(&volumes[0].path, root.join("offline"))?;
    assert!(matches!(
        group.delete(&disposable),
        Err(cipherfs::sync::ObjectStoreError::Transport(_))
    ));
    assert_ne!(probe_store.get(&disposable)?, Fetch::NotArrived);
    let statuses = volume_status(&vault, config.id)?;
    assert!(!statuses[0].online);
    assert_eq!(statuses.iter().filter(|status| status.online).count(), 5);
    let group = open_store_for_vault(&vault, &config.location)?;
    assert_eq!(
        VaultSyncEngine::new(&vault, group.as_ref()).store_id()?,
        config.id
    );
    std::fs::rename(root.join("offline"), &volumes[0].path)?;
    group.delete(&disposable)?;
    assert_eq!(probe_store.get(&disposable)?, Fetch::NotArrived);
    Ok(())
}

#[cfg(unix)]
#[test]
fn new_volume_group_uses_its_declared_object_paths() -> TestResult {
    use cipherfs::core::index::{DeviceId, store_layout::StoreLayout};
    use cipherfs::core::storage::VolumeConfig;
    use cipherfs::sync::{
        ObjectName, ObjectStore, PutResult, volumes::add_volume_store_with_layout,
    };
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let vault = Vault::create(root.join("vault"), "password")?;
    let path = root.join("disk");
    std::fs::create_dir(&path)?;
    let layout = StoreLayout::new(14, 2).ok_or("invalid test layout")?;
    let config = add_volume_store_with_layout(
        &vault,
        vec![VolumeConfig::new(path.clone())],
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
        Some(layout),
    )?;
    let group = cipherfs::sync::volumes::VolumeGroupStore::open(&config.location)?;
    assert_eq!(group.layout()?, layout);
    let payload = b"volume payload";
    let name = ObjectName::pack(DeviceId([7; 32]), 0x12345, payload)?;
    assert_eq!(
        group.put(&name, &mut payload.as_slice())?,
        PutResult::Created
    );
    assert!(
        path.join(
            layout
                .path_of(&name.to_string())
                .ok_or("invalid test name")?
        )
        .exists()
    );
    assert_eq!(
        group.get(&name)?,
        cipherfs::sync::Fetch::Found(payload.to_vec())
    );
    assert_eq!(
        group.list("p/", None, 10)?.entries[0].name,
        name.to_string()
    );
    Ok(())
}

/// `cmd` tools such as `mklink` do not accept the `\\?\` prefix that
/// canonical Windows paths carry.
#[cfg(windows)]
fn without_verbatim_prefix(path: &Path) -> std::path::PathBuf {
    let text = path.to_str().expect("UTF-8 test path");
    std::path::PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text))
}

#[test]
fn volume_roots_reject_aliases_overlap_and_client_directories() -> TestResult {
    use cipherfs::core::storage::VolumeConfig;
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let vault = Vault::create(root.join("vault"), "password")?;
    let disk = root.join("disk");
    let nested = disk.join("nested");
    std::fs::create_dir_all(&nested)?;
    let alias = root.join("alias");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&disk, &alias)?;
    // Symbolic links need a privilege on Windows; a junction does not.
    #[cfg(windows)]
    assert!(
        std::process::Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(without_verbatim_prefix(&alias))
            .arg(without_verbatim_prefix(&disk))
            .stdout(std::process::Stdio::null())
            .status()?
            .success()
    );
    let mut cases = vec![vec![disk.clone(), nested], vec![vault.info().path]];
    // A missing volume is skipped as a degraded disk, so the alias must
    // resolve. Windows may refuse to follow a junction its user created
    // (an untrusted mount point); then it cannot alias the disk either.
    match alias.canonicalize() {
        Ok(resolved) => {
            assert_eq!(resolved, disk);
            cases.push(vec![disk, alias]);
        }
        #[cfg(windows)]
        Err(error) if error.raw_os_error() == Some(448) => {}
        Err(error) => return Err(error.into()),
    }
    for paths in cases {
        let location = StoreLocation::Volumes {
            copies: 1,
            volumes: paths.into_iter().map(VolumeConfig::new).collect(),
        };
        assert!(
            cipherfs::sync::stores::validate_store_location(&vault.info().path, &location).is_err()
        );
    }
    Ok(())
}

#[test]
fn frozen_store_conversion_retains_every_object_and_supports_independent_export() -> TestResult {
    use cipherfs::core::{LogicalArtifactLimits, RecoveryKey, vault::InitInfo};
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sync/fixtures/core-v1");
    let temporary = tempfile::tempdir()?;
    let selected = std::env::var_os("CIPHERFS_VOLUME_CONVERSION_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("converted"));
    std::fs::create_dir(&selected)?;
    let root = selected.canonicalize()?;
    let path = root.join("store");
    std::fs::create_dir(&path)?;
    let inputs = files(&fixture.join("store"))?;
    let mut envelopes = Vec::new();
    for (name, bytes) in &inputs {
        let target = path.join(name);
        std::fs::create_dir_all(target.parent().ok_or("Missing object parent")?)?;
        std::fs::write(target, bytes)?;
        if name.starts_with("r") {
            envelopes.push(bytes.clone());
        }
    }
    let init: InitInfo = serde_json::from_slice(&std::fs::read(fixture.join("init-info.json"))?)?;
    let recovery = RecoveryKey::parse(&std::fs::read_to_string(fixture.join("recovery-key.txt"))?)?;
    let directory = DirectoryObjectStore::open(&path, ObjectStoreLimits::default())?;
    recovery_originals::append(&directory, &mut envelopes, None)?;
    let vault = Vault::join_with_recovery_key(
        temporary.path().join("vault"),
        "pw",
        "volume reader",
        &init,
        &recovery,
        &envelopes,
        LogicalArtifactLimits::default(),
    )?;
    let id = VaultSyncEngine::new(&vault, &directory).store_id()?;
    vault.add_store(StoreConfig::new(
        id,
        StoreLocation::Directory {
            path: path.clone(),
            cloud_folder: false,
        },
    ))?;
    convert_directory_store(&vault, id)?;
    let mut actual = files(&path)?;
    assert!(actual.remove(Path::new("cipherfs-volume.json")).is_some());
    assert_eq!(actual, inputs);
    let group = open_store_for_vault(&vault, &vault.stores()?[0].location)?;
    VaultSyncEngine::new(&vault, group.as_ref()).synchronize()?;
    cipherfs::sync::register_store_content_source(&vault, group)?;
    assert!(vault.fetch_missing_content()?.is_complete());
    let output = temporary.path().canonicalize()?.join("export");
    assert!(
        vault
            .export_plaintext(&output, Default::default())?
            .missing_content
            .is_empty()
    );
    assert_eq!(files(&output)?, files(&fixture.join("plaintext"))?);
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn cloud_volumes_cannot_bypass_the_existing_confirmation_barrier() -> TestResult {
    use cipherfs::core::storage::VolumeConfig;
    use cipherfs::sync::{ObjectStore, volumes::add_volume_store};
    if let Some(home) = std::env::var_os("CIPHERFS_VOLUME_CLOUD_TEST_HOME") {
        let home = std::path::PathBuf::from(home);
        let disk = home.join("Library/CloudStorage/OfflineFixture/volume");
        std::fs::create_dir_all(&disk)?;
        let vault = Vault::create(home.join("vault"), "pw")?;
        let directory = DirectoryObjectStore::open(&disk, ObjectStoreLimits::default())?;
        assert!(
            directory.requires_upload_confirmation(),
            "fixture must exercise C1 provider detection"
        );
        let result = add_volume_store(
            &vault,
            vec![VolumeConfig::new(disk.clone())],
            1,
            cipherfs::core::ObjectNameEncoding::CURRENT,
        );
        assert!(
            result.is_err(),
            "HDD volume groups must refuse provider folders until they forward the C1 barrier"
        );
        assert!(vault.stores()?.is_empty());
        assert!(!disk.join("cipherfs-volume.json").exists());
        let ordinary = home.join("ordinary-volume");
        std::fs::create_dir(&ordinary)?;
        let config = add_volume_store(
            &vault,
            vec![VolumeConfig::new(ordinary.clone())],
            1,
            cipherfs::core::ObjectNameEncoding::CURRENT,
        )?;
        let relocated = disk
            .parent()
            .ok_or("Missing cloud parent")?
            .join("existing-volume");
        std::fs::rename(ordinary, &relocated)?;
        let before = files(&relocated)?;
        let location = StoreLocation::Volumes {
            volumes: vec![VolumeConfig::new(relocated.clone())],
            copies: 1,
        };
        assert!(
            open_store_for_vault(&vault, &location).is_err(),
            "opening a relocated cloud volume must also refuse the bypass"
        );
        assert_eq!(files(&relocated)?, before);
        assert_eq!(vault.stores()?[0].id, config.id);
        return Ok(());
    }
    let temporary = tempfile::tempdir()?;
    let home = temporary.path().canonicalize()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "cloud_volumes_cannot_bypass_the_existing_confirmation_barrier",
            "--nocapture",
        ])
        .env("HOME", &home)
        .env("CIPHERFS_VOLUME_CLOUD_TEST_HOME", &home)
        .status()?;
    assert!(
        status.success(),
        "isolated cloud-root detection child failed"
    );
    Ok(())
}
