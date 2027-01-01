//! Private candidate: real Core metadata, cold owner/recovery opens and retained
//! multipart roots on Directory and the owning independent SigV4+STS fixture.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "iroh-p2p")]

use cipherfs::core::{
    LogicalArtifactLimits, StoreId, Vault,
    storage::{StoreConfig, StoreLocation},
    vault::PendingDevice,
};
use cipherfs::sync::{
    BackgroundSyncOptions, CredentialProvider, CredentialRequest, CredentialResult, ObjectName,
    ObjectStore, RelayConfig, S3Credentials, SyncedVault, VaultSyncEngine, collect_store,
};
use std::{path::Path, sync::Arc};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const PASSWORD: &str = "synthetic-artifact-owner-password";
fn maintenance_options() -> cipherfs::sync::StoreMaintenanceOptions {
    cipherfs::sync::StoreMaintenanceOptions {
        garbage_collection_enabled: true,
        ..Default::default()
    }
}

const BODY: &[u8] = b"actual cold multipart authenticated content";

struct FixtureProvider;
impl CredentialProvider for FixtureProvider {
    fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
        S3Credentials::from_secret_bytes(
            b"CIPHERFSTESTACCESS0001",
            b"cipherfs-fixture-only-secret-0001",
            Some(b"cipherfs-fixture-only-session-0001"),
            None,
        )
    }
}

fn large_owner(
    path: &Path,
    config: StoreConfig,
) -> TestResult<(Vault, cipherfs::core::RecoveryKey)> {
    let (owner, recovery) = Vault::create_with_recovery_key(path, PASSWORD)?;
    owner.add_store(config)?;
    owner.write_file("live-body", BODY)?;
    // Real management admission adds an authority segment to the recovery proof.
    let marker = PendingDevice::new("complete-causal-proof-marker")?;
    owner.enroll_device(&marker.request()?)?;
    Ok((owner, recovery))
}

fn names(store: &dyn ObjectStore, prefix: &str) -> TestResult<Vec<String>> {
    let mut names = Vec::new();
    let mut after = None;
    loop {
        let page = store.list(prefix, after.as_deref(), 1000)?;
        names.extend(page.entries.into_iter().map(|entry| entry.name));
        match page.next_after {
            Some(next) => {
                assert!(after.as_ref().is_none_or(|old| old < &next));
                after = Some(next);
            }
            None => return Ok(names),
        }
    }
}

fn phase(backend: &str, name: &str) {
    eprintln!("{}", serde_json::json!({"backend": backend, "phase": name}));
}

async fn cold_roundtrip(config: StoreConfig, root: &Path, backend: &str) -> TestResult {
    phase(backend, "create real owner metadata");
    let limits = LogicalArtifactLimits::new(256 * 1024 * 1024)?.with_max_entries_count(100000)?;
    let source_path = root.join("owner");
    let setup_path = source_path.clone();
    let (owner, recovery) =
        tokio::task::spawn_blocking(move || large_owner(&setup_path, config)).await??;
    let original_init = owner.init_info()?;
    phase(backend, "build recovery envelope");
    let (_, envelope) = owner
        .recovery_envelope(limits)?
        .ok_or("recovery envelope missing")?;
    // The proof holds only authority segments, so file writes do not grow it
    // and it is published as one ordinary recovery object.
    assert!(u64::try_from(envelope.len())? <= cipherfs::sync::MAX_OBJECT_SIZE_BYTES);
    drop(envelope);
    let client =
        SyncedVault::new_with_credential_provider(owner, Arc::new(FixtureProvider), limits);
    assert_eq!(client.artifact_limits()?, limits);
    let targets = client.configured_background_stores().await?;
    assert_eq!(targets.len(), 1);
    let store = targets[0].store.clone();
    drop(targets);
    let report = client
        .synchronize_store_with_maintenance(store.clone(), maintenance_options())
        .await?;
    phase(backend, "initial store exchange complete");
    assert!(!report.recovery_proof_deferred);
    let recovery_before = names(store.as_ref(), "r/")?;
    assert!(
        !recovery_before.is_empty(),
        "the recovery envelope must be published as an r/ object"
    );
    assert!(
        names(store.as_ref(), "m/")?.is_empty() && names(store.as_ref(), "f/")?.is_empty(),
        "an envelope within the object limit needs no multipart root or part"
    );
    let core = client.core()?;
    let verify_store = store.clone();
    let recovery_names = recovery_before.clone();
    tokio::task::spawn_blocking(move || -> TestResult {
        for text in recovery_names {
            let name = ObjectName::parse_checked(&text)?;
            if !matches!(name, ObjectName::Recovery { .. }) {
                return Err("unexpected object in the recovery namespace".into());
            }
            // Full Core cold join verifies the envelope below.
            match verify_store.get(&name)? {
                cipherfs::sync::Fetch::Found(bytes) if name.matches_payload(&bytes) => {}
                _ => return Err("recovery object is missing or does not match its name".into()),
            }
        }
        let store_id = VaultSyncEngine::new(&core, verify_store.as_ref()).store_id()?;
        collect_store(&core, verify_store.as_ref(), store_id, limits)?;
        Ok(())
    })
    .await??;
    assert_eq!(
        names(store.as_ref(), "r/")?,
        recovery_before,
        "collection must keep the recovery envelope"
    );
    assert!(names(store.as_ref(), "m/")?.is_empty() && names(store.as_ref(), "f/")?.is_empty());
    phase(backend, "close initial owner");
    client.close().await?;
    drop(client);
    // Drop the old scoped store before making a new owner context. A held S3
    // source cannot resolve after close; the existing lifecycle suite covers it.
    drop(store);
    phase(backend, "reopen original owner with explicit budget");
    let reopened = SyncedVault::open_with_credential_provider(
        &source_path,
        PASSWORD,
        Arc::new(FixtureProvider),
        limits,
    )
    .await?;
    assert_eq!(reopened.artifact_limits()?, limits);
    phase(backend, "read original owner body");
    assert_eq!(reopened.get("live-body").await?, BODY);
    reopened.close().await?;
    drop(reopened);
    phase(backend, "reopen original owner with default budget");
    let default = SyncedVault::open(&source_path, PASSWORD).await?;
    assert_eq!(default.artifact_limits()?, LogicalArtifactLimits::default());
    default.close().await?;
    drop(default);
    let recovered_path = root.join("recovered");
    phase(backend, "join recovered owner from store");
    let recovered = SyncedVault::join_with_recovery_key_with_credential_provider_and_maintenance(
        &recovered_path,
        PASSWORD,
        "cold-recovered",
        original_init,
        recovery,
        Arc::new(FixtureProvider),
        limits,
        maintenance_options(),
    )
    .await?;
    assert_eq!(recovered.artifact_limits()?, limits);
    phase(backend, "read recovered owner body");
    assert_eq!(recovered.get("live-body").await?, BODY);
    let targets = recovered.configured_background_stores().await?;
    recovered
        .enable_sync(BackgroundSyncOptions {
            maintenance: maintenance_options(),
            relay: RelayConfig::no_relay(),
            stores: targets,
            ..Default::default()
        })
        .await?;
    recovered.disable_sync().await?;
    phase(
        backend,
        "close recovered owner after background worker drain",
    );
    recovered.close().await?;
    drop(recovered);
    // Close must have drained budget-aware workers and released the Core lease.
    let reopened = Vault::open(&recovered_path, PASSWORD)?;
    phase(backend, "read recovered body with direct core reopen");
    assert_eq!(reopened.read_file("live-body")?, BODY);
    reopened.close()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn directory_recovery_envelope_survives_owner_cold_open_recovery_and_gc() -> TestResult {
    let root = tempfile::tempdir()?;
    let store = root.path().join("objects");
    std::fs::create_dir(&store)?;
    let config = StoreConfig {
        creation_layout: None,
        name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
        credential_ref: None,
        id: StoreId::random(),
        location: StoreLocation::Directory {
            cloud_folder: false,
            path: store,
        },
    };
    cold_roundtrip(config, root.path(), "directory").await
}

#[cfg(feature = "s3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_sts_s3_recovery_envelope_survives_provider_only_cold_open_recovery_and_gc()
-> TestResult {
    use std::io::Read;
    for name in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        assert!(
            std::env::var_os(name).is_none(),
            "AWS credential environment must be absent"
        );
    }
    let path = std::env::var_os("CIPHERFS_MULTIPART_S3_FIXTURE_READY_PATH")
        .ok_or("owning signature fixture ready path is required")?;
    let source = std::fs::File::open(path)?;
    assert!(source.metadata()?.len() <= 256);
    let mut bytes = Vec::new();
    source.take(257).read_to_end(&mut bytes)?;
    assert!(bytes.len() <= 256);
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Ready {
        endpoint_url: String,
    }
    let ready: Ready = serde_json::from_slice(&bytes)?;
    let port = ready
        .endpoint_url
        .strip_prefix("http://127.0.0.1:")
        .ok_or("fixture endpoint must be loopback")?
        .parse::<u16>()?;
    assert!(port != 0);
    let id = StoreId::random();
    let config = StoreConfig {
        creation_layout: None,
        name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
        credential_ref: None,
        id,
        location: StoreLocation::S3 {
            bucket: "test-bucket".into(),
            region: "us-east-1".into(),
            endpoint: Some(ready.endpoint_url),
            prefix: Some(format!("vault/artifact-owner/{id}")),
        },
    };
    let root = tempfile::tempdir()?;
    cold_roundtrip(config, root.path(), "s3").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_entry_budget_is_preserved_and_closed_clones_cannot_change_policy() -> TestResult {
    let root = tempfile::tempdir()?;
    let store_path = root.path().join("objects");
    std::fs::create_dir(&store_path)?;
    let (vault, recovery) = Vault::create_with_recovery_key(root.path().join("owner"), PASSWORD)?;
    for index in 0..4 {
        vault.write_file(&format!("entry-{index}"), b"")?;
    }
    // Recovery must verify the separate authority originals for this admission.
    let pending = PendingDevice::new("entry-budget-authority-marker")?;
    vault.enroll_device(&pending.request()?)?;
    let recovery_objects = vault.recovery_join_objects(LogicalArtifactLimits::default())?;
    let init_info = vault.init_info()?;
    let limits = LogicalArtifactLimits::new(64 * 1024 * 1024)?.with_max_entries_count(1)?;
    let client = SyncedVault::new_with_credential_provider(
        vault,
        Arc::new(cipherfs::sync::EnvironmentCredentialProvider),
        limits,
    );
    let clone = client.clone();
    assert_eq!(clone.artifact_limits()?, limits);
    let core = client.core()?;
    let store = cipherfs::sync::DirectoryObjectStore::open(
        &store_path,
        cipherfs::sync::ObjectStoreLimits::default(),
    )?;
    core.add_store(StoreConfig::new(
        VaultSyncEngine::new(&core, &store).store_id()?,
        StoreLocation::Directory {
            path: store_path,
            cloud_folder: false,
        },
    ))?;
    // The compact envelope fits, but a reader with the same owner policy
    // cannot verify all the signed originals within one entry.
    assert!(core.recovery_envelope(limits)?.is_some());
    assert!(matches!(
        Vault::join_with_recovery_key(
            root.path().join("over-budget"),
            PASSWORD,
            "budget-limited recovery",
            &init_info,
            &recovery,
            &recovery_objects,
            clone.artifact_limits()?,
        ),
        Err(cipherfs::core::Error::BudgetExceeded(_))
    ));
    assert!(names(&store, "r/")?.is_empty() && names(&store, "m/")?.is_empty());
    // The existing owner can still publish the envelope at the same limit.
    let report = VaultSyncEngine::new(&core, &store)
        .with_maintenance_options(maintenance_options())
        .with_logical_artifact_limits(limits)
        .synchronize()?;
    assert!(!report.recovery_proof_deferred);
    assert!(!names(&store, "r/")?.is_empty());
    drop(core);
    drop(store);
    client.close().await?;
    assert!(matches!(
        clone.artifact_limits(),
        Err(cipherfs::sync::SyncedVaultError::Closed)
    ));
    assert!(matches!(
        clone.credential_context(),
        Err(cipherfs::sync::SyncedVaultError::Closed)
    ));
    drop(client);
    drop(clone);
    Vault::open(root.path().join("owner"), PASSWORD)?.close()?;
    Ok(())
}
