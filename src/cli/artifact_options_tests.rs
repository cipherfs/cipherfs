//! Local budget flags and IPC policy fencing; no global state mutation.
use super::*;
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn global_byte_and_count_options_use_core_units_and_default_when_absent() -> TestResult {
    let unflagged = Cli::try_parse_from(["cipherfs", "open", "--vault", "unused"])?;
    assert_eq!(
        cipherfs::core::LocalArtifactOptions::new(
            unflagged.artifact_max_wire_size_bytes,
            unflagged.artifact_max_entries_count
        )?
        .logical_limits(),
        cipherfs::core::LogicalArtifactLimits::default()
    );
    for args in [
        vec![
            "cipherfs",
            "--artifact-max-wire-size-bytes",
            "67108864",
            "open",
            "--vault",
            "unused",
            "--artifact-max-entries-count",
            "12345",
        ],
        vec![
            "cipherfs",
            "open",
            "--vault",
            "unused",
            "--artifact-max-wire-size-bytes",
            "67108864",
            "--artifact-max-entries-count",
            "12345",
        ],
    ] {
        let cli = Cli::try_parse_from(args)?;
        let options = cipherfs::core::LocalArtifactOptions::new(
            cli.artifact_max_wire_size_bytes,
            cli.artifact_max_entries_count,
        )?;
        let limits = options.logical_limits();
        assert_eq!(limits.max_wire_size_bytes(), 64 * 1024 * 1024);
        assert_eq!(limits.max_entries_count(), 12345);
    }
    let cli = Cli::try_parse_from([
        "cipherfs",
        "open",
        "--vault",
        "unused",
        "--artifact-max-wire-size-bytes",
        "0",
    ])?;
    assert!(matches!(
        cipherfs::core::LocalArtifactOptions::new(
            cli.artifact_max_wire_size_bytes,
            cli.artifact_max_entries_count
        ),
        Err(cipherfs::core::Error::InvalidConfig(_))
    ));
    Ok(())
}

#[test]
fn active_owner_policy_cannot_be_raised_by_cli_or_invalid_owner_reply() -> TestResult {
    let limits = cipherfs::core::LogicalArtifactLimits::new(64 * 1024 * 1024)?
        .with_max_entries_count(12345)?;
    let exact = serde_json::json!({"max_wire_size_bytes": 67108864, "max_entries_count": 12345});
    crate::local_client::check_owner_policy(&exact, limits)?;
    for reply in [
        serde_json::json!({"max_wire_size_bytes": null, "max_entries_count": null}),
        serde_json::json!({"max_wire_size_bytes": 536870912, "max_entries_count": 12345}),
        serde_json::json!({"max_wire_size_bytes": 67108864, "max_entries_count": 12346}),
        serde_json::json!({"max_wire_size_bytes": "67108864", "max_entries_count": 12345}),
    ] {
        assert!(crate::local_client::check_owner_policy(&reply, limits).is_err());
    }
    assert_eq!(limits.max_wire_size_bytes(), 64 * 1024 * 1024);
    assert_eq!(limits.max_entries_count(), 12345);
    Ok(())
}

#[cfg(feature = "sync")]
#[test]
fn foreground_store_exchange_recovers_the_small_pending_tail() -> TestResult {
    use cipherfs::sync::{DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine};
    let root = tempfile::tempdir()?;
    let source = cipherfs::core::Vault::create(root.path().join("source"), "password")?;
    let pending = cipherfs::core::vault::PendingDevice::new("store-only reader")?;
    let bundle = source.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        root.path().join("reader"),
        "password",
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    let directory = root.path().join("store");
    std::fs::create_dir(&directory)?;
    let store = std::sync::Arc::new(DirectoryObjectStore::open(
        &directory,
        ObjectStoreLimits::default(),
    )?);
    cipherfs::sync::register_store_content_source(&reader, store.clone())?;
    // The source uploads to a store it has configured.
    let store_id = VaultSyncEngine::new(&source, store.as_ref()).store_id()?;
    source.add_store(cipherfs::core::storage::StoreConfig::new(
        store_id,
        cipherfs::core::storage::StoreLocation::Directory {
            path: directory,
            cloud_folder: false,
        },
    ))?;
    let body = b"foreground completion includes its recoverable metadata";
    source.write_file("small-tail", body)?;
    assert!(source.pending_record_count()? > 0);
    crate::artifact_options::engine(&source, store.as_ref()).synchronize()?;
    VaultSyncEngine::new(&reader, store.as_ref()).synchronize()?;
    assert_eq!(reader.read_file("small-tail")?, body);
    Ok(())
}
