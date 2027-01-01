//! Frozen format-1 vault directory from two devices and one volume store.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cipherfs::core::storage::StoreLocation;
#[cfg(feature = "sync")]
use cipherfs::core::storage::VolumeConfig;
use cipherfs::core::{Clock, ExportOptions, Role, Vault};
#[cfg(feature = "sync")]
use cipherfs::core::{
    LogicalArtifactLimits, ObjectNameEncoding, VaultWriteOptions, chunking::ChunkingStrategy,
    vault::PendingDevice,
};
#[cfg(feature = "sync")]
use cipherfs::sync::{
    ObjectStore, VaultSyncEngine, open_store_for_vault, register_store_content_source,
    volumes::add_volume_store,
};
#[cfg(unix)]
use redb::ReadableTable;
use redb::{ReadableDatabase, ReadableTableMetadata};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
#[cfg(unix)]
struct FarFutureClock;

#[cfg(unix)]
impl Clock for FarFutureClock {
    fn now_ms(&self) -> u64 {
        253_402_300_799_000
    }
}

const PASSWORD: &str = "frozen vault password";

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/core/vector-vault")
}

fn files(root: &Path) -> std::io::Result<BTreeMap<String, Vec<u8>>> {
    fn visit(root: &Path, path: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                visit(root, &entry.path(), out)?;
            } else {
                out.insert(
                    entry
                        .path()
                        .strip_prefix(root)
                        .map_err(std::io::Error::other)?
                        .to_string_lossy()
                        .replace('\\', "/"),
                    std::fs::read(entry.path())?,
                );
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out)?;
    Ok(out)
}

fn copy_tree(source: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(destination)?;
    std::fs::set_permissions(destination, std::fs::metadata(source)?.permissions())?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
            std::fs::set_permissions(target, entry.metadata()?.permissions())?;
        }
    }
    Ok(())
}

fn prepare_vault_copy(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fn secure(path: &Path) -> std::io::Result<()> {
            let metadata = match std::fs::symlink_metadata(path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            let is_directory = metadata.is_dir();
            std::fs::set_permissions(
                path,
                std::fs::Permissions::from_mode(if is_directory { 0o700 } else { 0o600 }),
            )?;
            if is_directory {
                for child in std::fs::read_dir(path)? {
                    secure(&child?.path())?;
                }
            }
            Ok(())
        }
        for name in [
            "staging",
            "storage",
            "cache",
            "cache-index.redb",
            ".cipherfs-owner",
        ] {
            secure(&path.join(name))?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(feature = "sync")]
fn sync(vault: &Vault, store: &dyn ObjectStore) -> TestResult {
    for _ in 0..2 {
        vault.flush_pending_records()?;
        VaultSyncEngine::new(vault, store).synchronize()?;
    }
    Ok(())
}

#[test]
#[cfg(feature = "sync")]
#[ignore = "one-time writer; CIPHERFS_WRITE_VECTOR_VAULT names a new staging directory"]
fn generate_vector_vault() -> TestResult {
    let Some(path) = std::env::var_os("CIPHERFS_WRITE_VECTOR_VAULT") else {
        return Ok(());
    };
    let root = PathBuf::from(path);
    if root.starts_with(env!("CARGO_MANIFEST_DIR")) {
        let tracked = std::process::Command::new("git")
            .args(["ls-files", "--"])
            .arg(&root)
            .output()?;
        if !tracked.status.success() || !tracked.stdout.is_empty() {
            return Err("Refusing to replace a Git-tracked vault fixture".into());
        }
    }
    std::fs::create_dir(&root)?;
    let root = root.canonicalize()?;
    let (a, recovery) = Vault::create_with_recovery_key(root.join("a"), PASSWORD)?;
    a.set_role(Role::Partial)?;
    a.publish_factory_policy()?;
    let mounted_volume = root.join("mounted-volume");
    std::fs::create_dir(&mounted_volume)?;
    let configuration = add_volume_store(
        &a,
        vec![VolumeConfig::new(mounted_volume.clone())],
        1,
        ObjectNameEncoding::CURRENT,
    )?;
    let store = open_store_for_vault(&a, &configuration.location)?;
    a.write_file("shared/readme.txt", b"frozen shared bytes\n")?;
    sync(&a, store.as_ref())?;
    let pending = PendingDevice::new("frozen second device")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(
        root.join("b"),
        PASSWORD,
        &bundle,
        LogicalArtifactLimits::default(),
    )?;
    b.set_role(Role::Partial)?;
    sync(&b, store.as_ref())?;
    b.write_file("from-b.txt", b"second device bytes\n")?;
    sync(&b, store.as_ref())?;
    sync(&a, store.as_ref())?;
    a.set_recovery_auto_accept(true)?;
    a.write_file("unpublished.txt", b"kept without the store\n")?;
    a.set_write_options(VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: 1,
        },
        ..VaultWriteOptions::default()
    })?;
    let large = (0..33_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    a.write_file("private/.DS_Store", &large)?;
    assert!(a.get_file_info("private/.DS_Store")?.local_only);
    assert!(!b.exists("unpublished.txt")?);
    for vault in [&a, &b] {
        register_store_content_source(vault, store.clone())?;
        assert!(vault.fetch_missing_content()?.is_complete());
    }
    std::fs::write(root.join("local-only.bin"), &large)?;
    let report = a.export_plaintext(root.join("expected-a"), ExportOptions::default())?;
    assert!(report.missing_content.is_empty());
    let report = b.export_plaintext(root.join("expected-b"), ExportOptions::default())?;
    assert!(report.missing_content.is_empty());
    std::fs::write(root.join("password.txt"), PASSWORD)?;
    std::fs::write(
        root.join("recovery-key.txt"),
        recovery.to_text().expose_secret(),
    )?;
    a.close()?;
    b.close()?;
    std::fs::rename(mounted_volume, root.join("volume"))?;
    let manifest = files(&root)?;
    let hashes: BTreeMap<_, _> = manifest
        .into_iter()
        .map(|(name, bytes)| (name, blake3::hash(&bytes).to_hex().to_string()))
        .collect();
    std::fs::write(
        root.join("hashes.json"),
        serde_json::to_vec_pretty(&hashes)?,
    )?;
    Ok(())
}

#[test]
fn frozen_vault_uses_redb_file_format_three() -> TestResult {
    let bytes = std::fs::read(fixture().join("a/metadata.redb"))?;
    assert_eq!(&bytes[..9], b"redb\x1a\x0a\xa9\x0d\x0a");
    assert_eq!(bytes[64], 3);
    assert_eq!(bytes[192], 3);
    Ok(())
}

// The frozen fixture records absolute Unix store paths, which a Windows
// vault cannot accept as its own local configuration.
#[cfg(unix)]
#[test]
fn frozen_vault_reopens_offline_and_retains_local_state() -> TestResult {
    let source = fixture();
    let hashes_bytes = std::fs::read(source.join("hashes.json"))?;
    assert_eq!(
        blake3::hash(&hashes_bytes).to_hex().as_str(),
        "a213eec6bc53988122db1d84538c14e157596870de76a7455ba50287984134c9"
    );
    let hashes: BTreeMap<String, String> = serde_json::from_slice(&hashes_bytes)?;
    let source_files = files(&source)?;
    assert_eq!(source_files.len(), hashes.len() + 1);
    for (name, hash) in &hashes {
        assert_eq!(
            blake3::hash(source_files.get(name).ok_or("fixture file missing")?)
                .to_hex()
                .as_str(),
            hash
        );
    }
    assert!(source.join("volume/cipherfs-volume.json").is_file());
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    for device in ["a", "b"] {
        copy_tree(&source.join(device), &root.join(device))?;
        prepare_vault_copy(&root.join(device))?;
    }
    let a = Vault::open_with_clock(root.join("a"), PASSWORD, Arc::new(FarFutureClock))?;
    let b = Vault::open_with_clock(root.join("b"), PASSWORD, Arc::new(FarFutureClock))?;
    assert!(a.get_file_info("private/.DS_Store")?.local_only);
    assert_eq!(
        a.read_file("private/.DS_Store")?,
        std::fs::read(source.join("local-only.bin"))?
    );
    assert!(a.exists("unpublished.txt")?);
    assert!(!b.exists("unpublished.txt")?);
    assert_eq!(b.read_file("from-b.txt")?, b"second device bytes\n");
    assert_eq!(b.role()?, Role::Partial);
    let config = a.stores()?;
    assert!(config.iter().any(
        |entry| matches!(&entry.location, StoreLocation::Volumes { volumes, .. }
        if volumes.iter().all(|volume| !volume.path.exists()))
    ));
    let export = root.join("export");
    let report = a.export_plaintext(&export, ExportOptions::default())?;
    assert!(report.missing_content.is_empty());
    assert_eq!(files(&export)?, files(&source.join("expected-a"))?);
    assert!(!export.join("private/.DS_Store").exists());
    let export_b = root.join("export-b");
    let report = b.export_plaintext(&export_b, ExportOptions::default())?;
    assert!(report.missing_content.is_empty());
    assert_eq!(files(&export_b)?, files(&source.join("expected-b"))?);
    a.close()?;
    b.close()?;
    let db = redb::Database::open(root.join("a/metadata.redb"))?;
    let transaction = db.begin_read()?;
    let pages = transaction.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
        "local_value_pages",
    ))?;
    assert!(pages.len()? > 0, "large local original must be paged");
    Ok(())
}

#[test]
fn frozen_pending_originals_reopen_without_publication() -> TestResult {
    struct ReplayClock;

    impl Clock for ReplayClock {
        fn now_ms(&self) -> u64 {
            1
        }
    }

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/core/vector-vault-pending");
    let hashes_bytes = std::fs::read(source.join("hashes.json"))?;
    assert_eq!(
        blake3::hash(&hashes_bytes).to_hex().as_str(),
        "97631cd79481f37d3aeb8e60db2b82f00ce89bc314b76251b79e0869c0d4b580"
    );
    let hashes: BTreeMap<String, String> = serde_json::from_slice(&hashes_bytes)?;
    assert_eq!(files(&source)?.len(), hashes.len() + 1);
    for (name, hash) in hashes {
        let bytes = std::fs::read(source.join(&name))?;
        assert_eq!(blake3::hash(&bytes).to_hex().as_str(), hash, "{name}");
    }
    let temporary = tempfile::tempdir()?;
    let copied = temporary.path().join("pending");
    copy_tree(&source, &copied)?;
    prepare_vault_copy(&copied)?;

    for _ in 0..2 {
        let vault = Vault::open_with_clock(&copied, "password", Arc::new(ReplayClock))?;
        assert_eq!(vault.pending_record_count()?, 2);
        assert_eq!(vault.read_file("first")?, b"first body");
        assert_eq!(vault.read_file("second")?, b"second body");
        drop(vault);
    }
    Ok(())
}

/// The converter takes two paths, an existing source and an absent destination.
/// The fixture password is supplied on stdin as one line.
#[test]
#[ignore = "requires CIPHERFS_LOCAL_CONVERTER for the schema transition under test"]
fn converted_vault_preserves_offline_export_and_publishes_pending_once() -> TestResult {
    use std::io::Write;
    use std::process::{Command, Stdio};

    struct OfflineClock;
    impl Clock for OfflineClock {
        fn now_ms(&self) -> u64 {
            1
        }
    }

    fn assert_disconnected(vault: &Vault) -> TestResult {
        for config in vault.stores()? {
            match config.location {
                StoreLocation::Directory { path, .. } => assert!(!path.exists()),
                StoreLocation::Volumes { volumes, .. } => {
                    assert!(volumes.iter().all(|volume| !volume.path.exists()));
                }
                _ => {
                    return Err(
                        "Conversion fixtures must use only disconnected local stores".into(),
                    );
                }
            }
        }
        Ok(())
    }

    let converter = std::env::var_os("CIPHERFS_LOCAL_CONVERTER")
        .ok_or("Set CIPHERFS_LOCAL_CONVERTER to the offline converter executable")?;
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/core");
    let workspace = tempfile::tempdir()?;
    let options = ExportOptions {
        include_local_only: true,
        ..ExportOptions::default()
    };
    for (fixture_name, relative_vault, password, pending) in [
        ("vector-vault-pending", "", "password", 2),
        ("vector-vault-checkpoint-contributions", "vault", "pw", 0),
        ("vector-vault", "a", PASSWORD, 0),
    ] {
        let fixture = fixtures.join(fixture_name);
        let root = workspace.path().join(fixture_name);
        let original = root.join("source");
        let baseline = root.join("baseline");
        let converted = root.join("converted");
        copy_tree(&fixture.join(relative_vault), &original)?;
        prepare_vault_copy(&original)?;
        copy_tree(&original, &baseline)?;

        let contribution = if fixture_name == "vector-vault-checkpoint-contributions" {
            let expected: serde_json::Value =
                serde_json::from_slice(&std::fs::read(fixture.join("expected.json"))?)?;
            Some(serde_json::from_value(expected["source"].clone())?)
        } else {
            None
        };
        let source = Vault::open_with_clock(&baseline, password, Arc::new(OfflineClock))?;
        assert_disconnected(&source)?;
        let before = source.local_frontier()?;
        let positions: Vec<_> = before.iter().map(|tip| (tip.device, tip.seq)).collect();
        // The synchronization export seals the pending tail. Read each held
        // original at its accepted position to keep this snapshot offline.
        let held_originals = |vault: &Vault| -> cipherfs::core::Result<Vec<_>> {
            positions
                .iter()
                .flat_map(|(device, last)| (1..=*last).map(move |seq| (device, seq)))
                .map(|(device, seq)| vault.segment(device, seq))
                .collect()
        };
        let originals = held_originals(&source)?;
        let identity = (source.vault_id()?, source.device_id()?);
        let finality = source
            .finality_head()?
            .map(|anchor| anchor.hash())
            .transpose()?;
        assert_eq!(source.pending_record_count()?, pending);
        if let Some(reference) = contribution {
            source.checkpoint_version_contribution(reference, 0)?;
        }
        let before_export = root.join("before");
        let report = source.export_plaintext(&before_export, options)?;
        drop(source);

        let mut child = Command::new(&converter)
            .arg(&original)
            .arg(&converted)
            .current_dir(&root)
            .stdin(Stdio::piped())
            .spawn()?;
        let password_result = writeln!(
            child.stdin.take().ok_or("Missing converter stdin")?,
            "{password}"
        );
        let status = child.wait()?;
        password_result?;
        assert!(
            status.success(),
            "{fixture_name}: converter returned {status}"
        );
        let after_export = root.join("after");
        let vault = Vault::open_with_clock(&converted, password, Arc::new(OfflineClock))?;
        assert_disconnected(&vault)?;
        assert_eq!((vault.vault_id()?, vault.device_id()?), identity);
        assert_eq!(vault.local_frontier()?, before);
        assert_eq!(held_originals(&vault)?, originals);
        assert_eq!(
            vault
                .finality_head()?
                .map(|anchor| anchor.hash())
                .transpose()?,
            finality
        );
        assert_eq!(vault.pending_record_count()?, pending);
        if let Some(reference) = contribution {
            vault.checkpoint_version_contribution(reference, 0)?;
        }
        assert_eq!(vault.export_plaintext(&after_export, options)?, report);
        assert_eq!(files(&after_export)?, files(&before_export)?);
        if pending > 0 {
            drop(vault);
            let vault = Vault::open_with_clock(&converted, password, Arc::new(OfflineClock))?;
            assert_eq!(vault.pending_record_count()?, pending);
            vault.flush_pending_records()?;
            assert_eq!(vault.pending_record_count()?, 0);
            let published = vault.export_segments_since(&positions)?;
            assert_eq!(published.len(), 1);
            vault.close()?;
            let reopened = Vault::open_with_clock(&converted, password, Arc::new(OfflineClock))?;
            reopened.flush_pending_records()?;
            assert_eq!(reopened.pending_record_count()?, 0);
            assert_eq!(reopened.export_segments_since(&positions)?, published);
            assert_eq!(reopened.read_file("first")?, b"first body");
            assert_eq!(reopened.read_file("second")?, b"second body");
        }
    }
    Ok(())
}

#[test]
fn frozen_version_sources_and_bootstrap_reopen() -> TestResult {
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/core/vector-vault-version-sources");
    let hashes_bytes = std::fs::read(source.join("hashes.json"))?;
    assert_eq!(
        blake3::hash(&hashes_bytes).to_hex().as_str(),
        "906ef1372361c9a1a89dfc738d0c7970d64a4182aac9513d8c53f29aecdef6b1"
    );
    let hashes: BTreeMap<String, String> = serde_json::from_slice(&hashes_bytes)?;
    assert_eq!(files(&source)?.len(), hashes.len() + 1);
    for (name, hash) in hashes {
        assert_eq!(
            blake3::hash(&std::fs::read(source.join(&name))?)
                .to_hex()
                .as_str(),
            hash,
            "{name}"
        );
    }
    let temporary = tempfile::tempdir()?;
    let copied = temporary.path().join("vault");
    copy_tree(&source.join("vault"), &copied)?;
    prepare_vault_copy(&copied)?;

    std::fs::remove_dir_all(copied.join(".cipherfs-owner"))?;
    let vault = Vault::open(&copied, "pw")?;
    assert!(vault.head("key").is_ok());
    assert!(
        vault
            .list_path_versions_page("key", None, None, 16)?
            .entries
            .len()
            >= 4
    );
    drop(vault);
    let db = redb::Database::open(copied.join("metadata.redb"))?;
    let tx = db.begin_read()?;
    assert_eq!(
        tx.open_table(redb::TableDefinition::<&[u8], &[u8]>::new("versions"))?
            .len()?,
        4
    );
    assert_eq!(
        tx.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
            "bootstrap_sources"
        ))?
        .len()?,
        2
    );
    Ok(())
}

#[test]
fn frozen_recovery_decision_reopens() -> TestResult {
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/core/vector-vault-recovery-claim");
    let hashes_bytes = std::fs::read(source.join("hashes.json"))?;
    assert_eq!(
        blake3::hash(&hashes_bytes).to_hex().as_str(),
        "c8e677ae63046f222763cee3556e290e55e7185453ad9376986db271d375586e"
    );
    let hashes: BTreeMap<String, String> = serde_json::from_slice(&hashes_bytes)?;
    assert_eq!(files(&source)?.len(), hashes.len() + 1);
    for (name, hash) in hashes {
        assert_eq!(
            blake3::hash(&std::fs::read(source.join(&name))?)
                .to_hex()
                .as_str(),
            hash,
            "{name}"
        );
    }
    let temporary = tempfile::tempdir()?;
    let copied = temporary.path().join("vault");
    copy_tree(&source.join("a"), &copied)?;
    prepare_vault_copy(&copied)?;

    std::fs::remove_dir_all(copied.join(".cipherfs-owner"))?;
    let vault = Vault::open(&copied, "pw")?;
    let claims = vault.recovery_claims()?;
    assert_eq!(claims.len(), 1);
    assert_eq!(
        claims[0].decision,
        cipherfs::core::RecoveryDecision::Objected
    );
    assert!(claims[0].objected);
    Ok(())
}

// The frozen fixture records absolute Unix store paths, which a Windows
// vault cannot accept as its own local configuration.
#[cfg(unix)]
#[test]
fn frozen_checkpoint_contributions_reopen() -> TestResult {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/core/vector-vault-checkpoint-contributions");
    let hashes_bytes = std::fs::read(source.join("hashes.json"))?;
    assert_eq!(
        blake3::hash(&hashes_bytes).to_hex().as_str(),
        "ac18f80f9f5a43f6670ac705d2ae271f17964bc575f315c6262b5b7ca6a714ab"
    );
    let hashes: BTreeMap<String, String> = serde_json::from_slice(&hashes_bytes)?;
    assert_eq!(files(&source)?.len(), hashes.len() + 1);
    for (name, hash) in hashes {
        assert_eq!(
            blake3::hash(&std::fs::read(source.join(&name))?)
                .to_hex()
                .as_str(),
            hash,
            "{name}"
        );
    }
    let expected: serde_json::Value =
        serde_json::from_slice(&std::fs::read(source.join("expected.json"))?)?;
    let original: cipherfs::core::index::SegmentRef =
        serde_json::from_value(expected["source"].clone())?;
    let minimum = expected["minimum_contributions"]
        .as_u64()
        .ok_or("missing contribution count")?;
    let temporary = tempfile::tempdir()?;
    let copied = temporary.path().join("vault");
    copy_tree(&source.join("vault"), &copied)?;
    prepare_vault_copy(&copied)?;

    std::fs::remove_dir_all(copied.join(".cipherfs-owner"))?;
    let vault = Vault::open(&copied, "pw")?;
    // The version follows its manifest pages in the segment, and page
    // records hold no retained original.
    assert!((0..4).any(|ordinal| {
        vault
            .checkpoint_version_contribution(original, ordinal)
            .is_ok()
    }));
    drop(vault);
    let db = redb::Database::open(copied.join("metadata.redb"))?;
    let tx = db.begin_read()?;
    let pool = tx.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
        "checkpoint_original_pool",
    ))?;
    let physical_count = pool
        .range([1u8].as_slice()..[2u8].as_slice())?
        .try_fold(0u64, |count, row| row.map(|_| count + 1))?;
    // The first counter is the number of additional admitted members
    // represented by physical group rows.
    let grouped_count = if let Some(row) = pool.get([0u8, 1].as_slice())? {
        let counts: [u8; 16] = row.value().try_into()?;
        u64::from_be_bytes(counts[..8].try_into()?)
    } else {
        0
    };
    assert!(
        physical_count
            .checked_add(grouped_count)
            .ok_or("pool count overflow")?
            >= minimum
    );
    Ok(())
}
