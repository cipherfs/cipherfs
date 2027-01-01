//! Production defaults must fence maintenance before a transport effect.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

#[path = "support/configured_store.rs"]
mod configured_store;
use cipherfs::core::{ObjectName, Vault};
use cipherfs::sync::{
    Fetch, ObjectPage, ObjectStore, ObjectStoreLimits, ObjectStoreResult, PutResult,
    StoreMaintenanceOptions, VaultSyncEngine,
};
use configured_store::configure_test_store;
use std::{
    io::Read,
    sync::atomic::{AtomicUsize, Ordering},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Default)]
struct Probe(AtomicUsize);
impl ObjectStore for Probe {
    fn limits(&self) -> ObjectStoreLimits {
        ObjectStoreLimits::default()
    }
    fn put(&self, _: &ObjectName, _: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(PutResult::Created)
    }
    fn get(&self, _: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Fetch::NotArrived)
    }
    fn list(&self, _: &str, _: Option<&str>, _: usize) -> ObjectStoreResult<ObjectPage> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ObjectPage {
            entries: Vec::new(),
            next_after: None,
        })
    }
    fn delete(&self, _: &ObjectName) -> ObjectStoreResult<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
    fn create_descriptor(&self, _: &[u8]) -> ObjectStoreResult<PutResult> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(PutResult::Created)
    }
}

#[test]
fn disabled_checkpoint_publication_does_not_start_checkpoint_io() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    let store = Probe::default();
    let publication = vault.reserve_checkpoint_publication()?;
    assert!(
        VaultSyncEngine::new(&vault, &store)
            .with_maintenance_options(StoreMaintenanceOptions {
                checkpoint_publication_enabled: false,
                ..Default::default()
            })
            .publish_checkpoint_step(publication)
            .is_err()
    );
    assert_eq!(store.0.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn production_switches_default_to_checkpoints_only_and_reject_unknown_configuration() -> TestResult
{
    let options = StoreMaintenanceOptions::default();
    let value = serde_json::to_value(options)?;
    let fields = value.as_object().ok_or("options are an object")?;
    // Anchored collection owns repacking, and index compaction has no
    // reserved switch. The application finality profile adds one field.
    assert_eq!(fields.len(), 10);
    assert_eq!(fields["finality_application_profile_enabled"], false);
    // Checkpoint publication and bootstrap are the only mechanisms on by default.
    for (name, field) in fields {
        if let Some(enabled) = field.as_bool() {
            assert_eq!(
                enabled,
                matches!(
                    name.as_str(),
                    "checkpoint_publication_enabled" | "checkpoint_bootstrap_enabled"
                ),
                "{name}"
            );
        }
    }
    assert_eq!(fields["checkpoint_min_new_segments_count"], 4096);
    assert_eq!(fields["checkpoint_generation_span_ms"], u64::MAX);
    assert_eq!(
        serde_json::from_str::<StoreMaintenanceOptions>("{}")?,
        options
    );
    assert!(
        serde_json::from_str::<StoreMaintenanceOptions>("{\"checkpoint_enabled\":true}").is_err()
    );
    println!("{}", serde_json::to_string(&options)?);
    Ok(())
}

#[test]
fn zero_checkpoint_generation_span_is_rejected() {
    assert!(
        StoreMaintenanceOptions {
            checkpoint_generation_span_ms: 0,
            ..Default::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn required_local_audit_does_not_publish_audit_objects_in_production() -> TestResult {
    use cipherfs::core::audit::{AuditConfig, AuditEntryPoint, AuditMode};
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    let mut config = AuditConfig::default();
    config
        .mode_overrides
        .insert(AuditEntryPoint::Core, AuditMode::Required);
    vault.set_audit_config(config)?;
    vault.put_object(b"binary\0/key", b"required local audit")?;
    // Keep a sealed local snapshot to test the production export gate.
    vault.flush_audit()?;
    assert!(!vault.pending_audit_objects(128)?.is_empty());
    std::fs::create_dir(root.path().join("store"))?;
    let store = cipherfs::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        ObjectStoreLimits::default(),
    )?;
    configure_test_store(&vault, &store, false)?;
    let report = VaultSyncEngine::new(&vault, &store).synchronize()?;
    assert!(report.audit.deferred);
    assert_eq!(report.audit.acknowledged_segments_count, 0);
    assert!(!vault.pending_audit_objects(128)?.is_empty());
    let mut after = None;
    loop {
        let page = store.list("", after.as_deref(), 1000)?;
        for entry in page.entries {
            assert!(matches!(
                entry.name.split('/').next(),
                Some("v" | "s" | "i" | "p" | "r")
            ));
        }
        if page.next_after.is_none() {
            break;
        }
        after = page.next_after;
    }
    configure_test_store(&vault, &store, false)?;
    let report = VaultSyncEngine::new(&vault, &store)
        .with_maintenance_options(StoreMaintenanceOptions {
            audit_publication_enabled: true,
            ..Default::default()
        })
        .synchronize()?;
    assert!(report.audit.acknowledged_segments_count > 0);
    assert!(!store.list("a/", None, 1000)?.entries.is_empty());
    Ok(())
}
