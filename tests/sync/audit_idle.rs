use cipherfs::core::{
    Clock, Vault,
    audit::{AuditConfig, AuditContext, AuditEntryPoint, AuditMode},
};
use cipherfs::sync::{DirectoryObjectStore, ObjectStore, StoreMaintenanceOptions, VaultSyncEngine};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

type TestResult = Result<(), Box<dyn std::error::Error>>;
fn fixture(
    mode: AuditMode,
) -> Result<
    (
        tempfile::TempDir,
        Arc<TestClock>,
        Vault,
        DirectoryObjectStore,
    ),
    Box<dyn std::error::Error>,
> {
    let root = tempfile::tempdir()?;
    let clock = Arc::new(TestClock(AtomicU64::new(0)));
    let vault = Vault::create_with_clock(root.path().join("vault"), "test-only", clock.clone())?;
    let mut config = AuditConfig::default();
    config
        .mode_overrides
        .insert(AuditEntryPoint::DaemonBackground, mode);
    vault.set_audit_config(config)?;
    std::fs::create_dir(root.path().join("store"))?;
    let store = DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    for _ in 0..4 {
        vault.flush_pending_records()?;
        vault.flush_audit()?;
        engine(&vault, &store).synchronize()?;
    }
    assert_eq!(vault.audit_status()?.outbox_length_bytes, 0);
    Ok((root, clock, vault, store))
}
fn engine<'a>(vault: &'a Vault, store: &'a DirectoryObjectStore) -> VaultSyncEngine<'a> {
    VaultSyncEngine::new(vault, store).with_maintenance_options(StoreMaintenanceOptions {
        audit_publication_enabled: true,
        ..Default::default()
    })
}
fn completion(succeeded: bool) -> cipherfs::core::audit::AuditCompletion {
    use cipherfs::core::audit::*;
    AuditCompletion {
        result: if succeeded {
            AuditResult::Succeeded
        } else {
            AuditResult::Failed
        },
        error_code: (!succeeded).then_some(AuditErrorCode::Unavailable),
        delivery_state: AuditDeliveryState::Unknown,
        input_bytes: None,
        output_bytes: None,
        result_count: None,
        count_accuracy: AuditCountAccuracy::Unknown,
    }
}

#[test]
fn idle_daemon_polling_for_one_hour_does_not_create_audit_objects() -> TestResult {
    let (_root, clock, vault, store) = fixture(AuditMode::BestEffort)?;
    let before = store.list("a/", None, 1000)?.entries.len();
    let durable_before = vault.audit_status()?.last_durable_event_sequence;
    for _ in 0..=720 {
        clock.0.fetch_add(5000, Ordering::SeqCst);
        AuditContext::background(true)
            .run(|| engine(&vault, &store).synchronize_maintenance_poll())?;
    }
    let after = store.list("a/", None, 1000)?;
    assert!(after.next_after.is_none());
    assert_eq!(
        after.entries.len(),
        before,
        "Idle daemon polling exported a new audit object"
    );
    let status = vault.audit_status()?;
    assert_eq!(status.last_durable_event_sequence, durable_before);
    assert_eq!(status.outbox_length_bytes, 0);
    assert_eq!(status.pending_operations_count, 0);
    assert_eq!(status.lost_events_count, 0);
    vault.close()?;
    Ok(())
}

#[test]
fn required_idle_poll_retains_its_durable_start_and_finish() -> TestResult {
    let (_root, _clock, vault, store) = fixture(AuditMode::Required)?;
    let before = vault.audit_status()?.last_durable_event_sequence;
    AuditContext::background(true).run(|| engine(&vault, &store).synchronize_maintenance_poll())?;
    assert_eq!(
        vault.audit_status()?.last_durable_event_sequence,
        before + 2
    );
    vault.close()?;
    Ok(())
}

#[test]
fn failed_best_effort_poll_cannot_be_suppressed_as_idle() -> TestResult {
    let (_root, _clock, vault, _store) = fixture(AuditMode::BestEffort)?;
    let before = vault.audit_status()?.last_durable_event_sequence;
    AuditContext::background(true).run(|| {
        vault
            .begin_audit_maintenance_poll()?
            .finish_maintenance_poll(completion(false), true)
    })?;
    assert_eq!(
        vault.audit_status()?.last_durable_event_sequence,
        before + 2
    );
    vault.close()?;
    Ok(())
}

#[test]
fn committed_poll_cannot_be_suppressed_as_idle() -> TestResult {
    let (_root, _clock, vault, _store) = fixture(AuditMode::BestEffort)?;
    let before = vault.audit_status()?.last_durable_event_sequence;
    AuditContext::background(true).run(|| -> cipherfs::core::Result<()> {
        let attempt = vault.begin_audit_maintenance_poll()?;
        attempt
            .context()
            .run(|| vault.write_file("actual-work", b"body"))?;
        attempt.finish_maintenance_poll(completion(true), true)
    })?;
    assert!(vault.audit_status()?.last_durable_event_sequence >= before + 3);
    assert_eq!(vault.read_file("actual-work")?, b"body");
    vault.close()?;
    Ok(())
}
