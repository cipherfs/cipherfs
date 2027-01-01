//! Store-only join, cold reads and export of the permanent core-v1 fixture.
#[path = "support/recovery_originals.rs"]
mod recovery_originals;

use cipherfs::core::{LogicalArtifactLimits, RecoveryKey, Vault, vault::InitInfo};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectName, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
    register_store_content_source,
};
use std::{collections::BTreeMap, path::Path, sync::Arc};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn read_init_info(bytes: &[u8]) -> Result<InitInfo, serde_json::Error> {
    let document: serde_json::Value = serde_json::from_slice(bytes)?;
    serde_json::from_value(document.clone())
}

fn files(root: &Path) -> std::io::Result<BTreeMap<String, Vec<u8>>> {
    fn visit(root: &Path, path: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                visit(root, &entry.path(), out)?;
            } else {
                let relative = entry
                    .path()
                    .strip_prefix(root)
                    .map_err(std::io::Error::other)?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(relative, std::fs::read(entry.path())?);
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out)?;
    Ok(out)
}

#[test]
fn frozen_core_v1_store_only_join_and_reopen() -> TestResult {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sync/fixtures/core-v1");
    assert_eq!(
        blake3::hash(&std::fs::read(fixture.join("hashes.json"))?)
            .to_hex()
            .as_str(),
        "ceb0fa1ac19410001092f07d5f460a042861a382dda4c938a1912b5c58683b92"
    );
    let inputs = files(&fixture)?;
    let manifest: BTreeMap<String, String> =
        serde_json::from_slice(&std::fs::read(fixture.join("hashes.json"))?)?;
    assert_eq!(inputs.len(), manifest.len() + 1);
    for (path, expected) in &manifest {
        let bytes = inputs.get(path).ok_or("Frozen fixture input missing")?;
        assert_eq!(blake3::hash(bytes).to_hex().as_str(), expected, "{path}");
    }
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let store_path = root.join("store");
    let mut envelopes = Vec::new();
    for (path, bytes) in &inputs {
        if let Some(relative) = path.strip_prefix("store/") {
            let target = store_path.join(relative);
            std::fs::create_dir_all(target.parent().ok_or("Store object parent missing")?)?;
            std::fs::write(target, bytes)?;
            if relative.starts_with("r/") {
                envelopes.push(bytes.clone());
            }
        }
    }
    assert!(!envelopes.is_empty());
    let store = Arc::new(DirectoryObjectStore::open(
        &fixture.join("store"),
        ObjectStoreLimits::default(),
    )?);
    let checkpoints: Vec<_> = store
        .list("c/", None, 1000)?
        .entries
        .into_iter()
        .map(|entry| ObjectName::parse_checked(&entry.name))
        .collect::<Result<_, _>>()?;
    assert!(
        !checkpoints.is_empty(),
        "fixture must contain a checkpoint manifest"
    );
    let sealed: Vec<_> = store
        .list("i/", None, 1000)?
        .entries
        .into_iter()
        .filter(|entry| !entry.name.contains(".open-"))
        .collect();
    assert!(
        !sealed.is_empty(),
        "fixture must contain a native sealed index container"
    );
    let init = read_init_info(inputs.get("init-info.json").ok_or("Init info missing")?)?;
    assert!(
        init.stores.is_empty(),
        "Frozen input cannot name an external store"
    );
    let recovery = RecoveryKey::parse(std::str::from_utf8(
        inputs
            .get("recovery-key.txt")
            .ok_or("Recovery key missing")?,
    )?)?;
    let vault_path = root.join("fresh");
    recovery_originals::append(store.as_ref(), &mut envelopes, None)?;
    let vault = Vault::join_with_recovery_key(
        &vault_path,
        "pw",
        "frozen core reader",
        &init,
        &recovery,
        &envelopes,
        LogicalArtifactLimits::default(),
    )?;
    let mut expected_data = std::collections::BTreeSet::new();
    for name in checkpoints {
        let bytes = match store.get(&name)? {
            cipherfs::sync::Fetch::Found(bytes) => bytes,
            cipherfs::sync::Fetch::NotArrived => return Err("checkpoint manifest missing".into()),
        };
        expected_data.extend(vault.checkpoint_manifest_data_names(
            name,
            &bytes,
            &mut |data_name| {
                match store
                    .get(data_name)
                    .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?
                {
                    cipherfs::sync::Fetch::Found(bytes) => Ok(Some(bytes)),
                    cipherfs::sync::Fetch::NotArrived => Ok(None),
                }
            },
        )?);
    }
    let listed_data: std::collections::BTreeSet<_> = store
        .list("k/", None, 1000)?
        .entries
        .into_iter()
        .map(|entry| ObjectName::parse_checked(&entry.name))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        expected_data, listed_data,
        "checkpoint reachability must equal the k/ fixture listing"
    );
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);
    let report = VaultSyncEngine::new(&vault, store.as_ref()).synchronize()?;
    assert_eq!(report.rejected_segments, 0);
    register_store_content_source(&vault, store.clone())?;
    assert!(vault.fetch_missing_content()?.is_complete());
    for entry in vault.list_files()? {
        let expected = inputs
            .get(&format!("plaintext/{}", entry.path))
            .ok_or("Expected PATH bytes missing")?;
        assert_eq!(&vault.read_file(&entry.path)?, expected);
    }
    for object in vault.list_objects()? {
        vault.get_object(&object.key)?;
    }
    vault.fsck(true)?;
    vault.close()?;
    let vault = Vault::open(&vault_path, "pw")?;
    assert_eq!(
        vault.get_object(b"raw\0/key")?,
        b"object body from the second member"
    );
    assert_eq!(vault.get_object(&[0xa5; 1024])?, b"maximum key");
    assert_eq!(vault.get_object(b"empty\0object")?, b"");
    assert!(vault.get_object(b"deleted-object").is_err());
    let output = root.join("export");
    assert!(
        vault
            .export_plaintext(&output, Default::default())?
            .missing_content
            .is_empty()
    );
    let expected: BTreeMap<_, _> = inputs
        .iter()
        .filter_map(|(path, bytes)| {
            path.strip_prefix("plaintext/")
                .map(|path| (path.to_owned(), bytes.clone()))
        })
        .collect();
    assert_eq!(files(&output)?, expected);
    for path in std::str::from_utf8(
        inputs
            .get("empty-directories.txt")
            .ok_or("Empty directories missing")?,
    )?
    .lines()
    {
        assert!(output.join(path).is_dir(), "Empty directory {path}");
    }
    assert_eq!(
        files(&fixture)?,
        inputs,
        "Compatibility checks must not write the frozen fixture"
    );
    vault.close()?;
    Ok(())
}

#[test]
fn frozen_wide_store_is_read_by_the_native_reader() -> TestResult {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sync/fixtures/core-v1-wide");
    assert_eq!(
        blake3::hash(&std::fs::read(fixture.join("hashes.json"))?)
            .to_hex()
            .as_str(),
        "c781cca52f27980311ea153d8534b24bae992fe2a9c881b086ef10a624471e0f"
    );
    let manifest: BTreeMap<String, String> =
        serde_json::from_slice(&std::fs::read(fixture.join("hashes.json"))?)?;
    for (name, hash) in manifest {
        assert_eq!(
            blake3::hash(&std::fs::read(fixture.join(name))?)
                .to_hex()
                .as_str(),
            hash
        );
    }
    let init = read_init_info(&std::fs::read(fixture.join("init-info.json"))?)?;
    let recovery = RecoveryKey::parse(&std::fs::read_to_string(fixture.join("recovery-key.txt"))?)?;
    let temporary = tempfile::tempdir()?;
    let store_path = temporary.path().join("store");
    for (name, bytes) in files(&fixture.join("store"))? {
        let path = store_path.join(name);
        std::fs::create_dir_all(path.parent().ok_or("store path has no parent")?)?;
        std::fs::write(path, bytes)?;
    }
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);
    let mut envelopes = store
        .list("r/", None, 1000)?
        .entries
        .into_iter()
        .map(|entry| {
            let name = ObjectName::parse_checked(&entry.name)?;
            match store.get(&name)? {
                cipherfs::sync::Fetch::Found(bytes) => Ok(bytes),
                cipherfs::sync::Fetch::NotArrived => Err("recovery object missing".into()),
            }
        })
        .collect::<Result<Vec<Vec<u8>>, Box<dyn std::error::Error>>>()?;
    let vault_path = temporary.path().join("vault");
    recovery_originals::append(store.as_ref(), &mut envelopes, None)?;
    let vault = Vault::join_with_recovery_key(
        &vault_path,
        "pw",
        "wide fixture reader",
        &init,
        &recovery,
        &envelopes,
        LogicalArtifactLimits::default(),
    )?;
    let sync_report = VaultSyncEngine::new(&vault, store.as_ref()).synchronize()?;
    assert_eq!(sync_report.rejected_segments, 0);
    register_store_content_source(&vault, store)?;
    assert!(vault.fetch_missing_content()?.is_complete());
    vault.close()?;
    let vault = Vault::open(&vault_path, "pw")?;
    let files = vault.list_files()?;
    assert!(!files.is_empty());
    for entry in files {
        assert_eq!(
            vault.read_file(&entry.path)?,
            std::fs::read(fixture.join("plaintext").join(&entry.path))?
        );
    }
    let objects = vault.list_objects()?;
    assert!(!objects.is_empty());
    for object in objects {
        vault.get_object(&object.key)?;
    }
    vault.close()?;
    Ok(())
}

#[test]
fn frozen_checkpoint_bootstraps_without_covered_index_containers() -> TestResult {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};

    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sync/fixtures/core-v1-anchored");
    let inputs = files(&fixture)?;
    let hashes = inputs
        .get("hashes.json")
        .ok_or("Frozen fixture hashes missing")?;
    assert_eq!(
        blake3::hash(hashes).to_hex().as_str(),
        "a3c0873685e16f4f465debd8bc4f09ce74bb73227706c71f4b0e295d4b14dfb4"
    );
    let manifest: BTreeMap<String, String> = serde_json::from_slice(hashes)?;
    assert_eq!(inputs.len(), manifest.len() + 1);
    let temporary = tempfile::tempdir()?;
    let store_path = temporary.path().canonicalize()?.join("store");
    for (path, expected) in &manifest {
        let bytes = inputs.get(path).ok_or("Frozen fixture input missing")?;
        assert_eq!(blake3::hash(bytes).to_hex().as_str(), expected, "{path}");
        if let Some(relative) = path.strip_prefix("store/") {
            let target = store_path.join(relative);
            std::fs::create_dir_all(target.parent().ok_or("Store object parent missing")?)?;
            std::fs::write(target, bytes)?;
        }
    }
    let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default())?;
    let stores = store.list("s/", None, 2)?;
    assert_eq!(stores.entries.len(), 1);
    assert!(stores.next_after.is_none());
    let ObjectName::Store(store_id) = ObjectName::parse_checked(&stores.entries[0].name)? else {
        return Err("Frozen fixture store identity is malformed".into());
    };
    let mut init = read_init_info(inputs.get("init-info.json").ok_or("Init info missing")?)?;
    let recovery = RecoveryKey::parse(std::str::from_utf8(
        inputs
            .get("recovery-key.txt")
            .ok_or("Recovery key missing")?,
    )?)?;
    init.stores = vec![StoreConfig::new(
        store_id,
        StoreLocation::Directory {
            path: store_path,
            cloud_folder: false,
        },
    )];
    let vault_path = temporary.path().join("vault");
    let vault = cipherfs::sync::stores::join_with_recovery_key(
        &vault_path,
        "pw",
        "frozen checkpoint reader",
        &init,
        &recovery,
    )?;
    let anchor = vault
        .finality_head()?
        .ok_or("Frozen fixture anchor was not admitted")?;
    assert_eq!(anchor.height, 2);
    let suffix = store.list("i/", None, 1000)?;
    assert!(suffix.next_after.is_none() && !suffix.entries.is_empty());
    for entry in suffix.entries {
        let ObjectName::SegmentContainer { device, first, .. } =
            ObjectName::parse_checked(&entry.name)?
        else {
            return Err("Frozen fixture index suffix is not sealed".into());
        };
        assert!(
            anchor
                .frontier
                .iter()
                .find(|tip| tip.device == device)
                .is_none_or(|tip| first > tip.seq)
        );
    }
    assert_eq!(vault.read_file("first-return")?, b"first offline write");
    assert_eq!(vault.read_file("second-return")?, b"second offline write");
    let admitted = anchor.hash()?;
    vault.close()?;
    let reopened = Vault::open(&vault_path, "pw")?;
    assert_eq!(
        reopened
            .finality_head()?
            .ok_or("Frozen fixture anchor lost")?
            .hash()?,
        admitted
    );
    reopened.close()?;
    Ok(())
}
