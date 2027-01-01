//! Constructor option and owner lifetime regressions.
use super::*;
type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
fn immutable_options_survive_provider_reset_and_closed_clone_drain() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("owner");
    let options = ClientOptions::new(Some(64 * 1024 * 1024), Some(1234))?;
    let client = Client::create_with_options(&path, "synthetic-options-password", options)?;
    assert_eq!(client.options()?, options);
    client.write_file("body", b"preserved", ContentType::Detect, Publish::Rules)?;
    let recovery_secret = client.set_up_recovery_key()?;
    let clone = client.vault.clone();
    client.close()?;
    assert!(matches!(
        clone.artifact_limits(),
        Err(SyncedVaultError::Closed)
    ));
    let changed = Client::reset_password_with_recovery_key_and_options(
        &path,
        recovery_secret.expose_secret(),
        "synthetic-new-password",
        options,
    )?;
    assert_eq!(changed.options()?, options);
    assert_eq!(changed.read_file("body")?, b"preserved");
    changed.close()?;
    let default_owner = Client::open(&path, "synthetic-new-password")?;
    assert_eq!(default_owner.options()?, ClientOptions::default());
    default_owner.close()?;
    Ok(())
}

#[test]
fn invalid_local_budgets_fail_core_validation_before_any_path_exists() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("must-not-exist");
    for (bytes, count) in [
        (Some(0), None),
        (Some(513 * 1024 * 1024), None),
        (None, Some(0)),
    ] {
        let result = ClientOptions::new(bytes, count);
        assert!(matches!(
            result,
            Err(cipherfs::core::Error::InvalidConfig(_))
        ));
        assert!(!path.exists());
    }
    assert_eq!(ClientOptions::new(None, None)?, ClientOptions::default());
    let count_only = ClientOptions::new(None, Some(23))?;
    let limits = count_only.logical_limits();
    assert_eq!(limits.max_wire_size_bytes(), 32 * 1024 * 1024 - 16);
    assert_eq!(limits.max_entries_count(), 23);
    Ok(())
}

#[tokio::test]
async fn options_constructor_keeps_existing_synchronous_runtime_rejection() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("runtime-rejected");
    let options = ClientOptions::new(Some(64 * 1024 * 1024), Some(1234))?;
    let result = Client::create_with_options(&path, "synthetic-options-password", options);
    assert!(matches!(result, Err(Error::Runtime(_))));
    assert!(!path.exists());
    Ok(())
}
