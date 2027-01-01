//! A daemon store exchange is one maintenance operation in the access audit,
//! however many units, packs or segments it touches.

// Test output includes bounded diagnostic and measurement receipts.
#![allow(clippy::print_stdout, clippy::print_stderr)]
// Each round's audit summary goes to stderr for whoever reads the test log.
#![allow(clippy::print_stderr)]
use cipherfs::core::audit::{
    AuditCompletion, AuditContext, AuditCountAccuracy, AuditDeliveryState, AuditEvent,
    AuditEventKind, AuditOperation, AuditResult,
};
use cipherfs::core::{
    Vault,
    storage::{StoreConfig, StoreLocation},
};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
};
use std::collections::{BTreeMap, BTreeSet};
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The daemon store loop's boundary, reproduced without the async runtime.
fn daemon_round(vault: &Vault, store: &DirectoryObjectStore) -> TestResult {
    round(vault, store, false)
}

/// A daemon round that also publishes audit ciphertext, as `serve` does.
fn publishing_round(vault: &Vault, store: &DirectoryObjectStore) -> TestResult {
    round(vault, store, true)
}

fn round(vault: &Vault, store: &DirectoryObjectStore, publish_audit: bool) -> TestResult {
    AuditContext::background(true).run(|| -> TestResult {
        let attempt = vault.begin_audit_frontend(AuditOperation::SyncPublish)?;
        let result = attempt.context().run(|| {
            let engine = VaultSyncEngine::new(vault, store);
            if publish_audit {
                engine
                    .with_maintenance_options(cipherfs::sync::StoreMaintenanceOptions {
                        audit_publication_enabled: true,
                        ..Default::default()
                    })
                    .synchronize()
            } else {
                engine.synchronize()
            }
        });
        attempt.finish(AuditCompletion {
            result: if result.is_ok() {
                AuditResult::Succeeded
            } else {
                AuditResult::Failed
            },
            error_code: None,
            delivery_state: AuditDeliveryState::Unknown,
            input_bytes: None,
            output_bytes: None,
            result_count: None,
            count_accuracy: AuditCountAccuracy::Unknown,
        })?;
        result?;
        Ok(())
    })
}

/// Every durable event, local spool and published store objects together.
fn events(
    vault: &Vault,
    store: &DirectoryObjectStore,
) -> Result<Vec<AuditEvent>, Box<dyn std::error::Error>> {
    vault.flush_audit()?;
    let mut objects = vault.local_audit_query_objects()?;
    let mut after = None;
    loop {
        let page = store.list("a/", after.as_deref(), 1000)?;
        for entry in page.entries {
            let name = ObjectName::parse_checked(&entry.name)?;
            if let Fetch::Found(bytes) = store.get(&name)? {
                objects.push((name, bytes));
            }
        }
        match page.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    let mut seen = BTreeSet::new();
    let mut all = Vec::new();
    for (_, bytes) in objects {
        for event in vault.decode_audit_segment(&bytes)?.events {
            if seen.insert(event.event_id) {
                all.push(event);
            }
        }
    }
    all.sort_by_key(|e| e.sequence);
    Ok(all)
}

fn summary(events: &[&AuditEvent]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for e in events {
        *map.entry(format!(
            "{:?}/{:?}/{:?}/parent={}",
            e.operation,
            e.operation_layer,
            e.event_kind,
            e.parent_operation_id.is_some()
        ))
        .or_default() += 1;
    }
    map
}

fn pair(root: &std::path::Path) -> Result<(Vault, Vault), Box<dyn std::error::Error>> {
    let a = Vault::create(root.join("a"), "pw")?;
    let pending = cipherfs::core::vault::PendingDevice::new("reader")?;
    let bundle = (&a).enroll_device(&pending.request()?)?;
    let b = pending.complete(
        root.join("b"),
        "pw",
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    Ok((a, b))
}

fn attach(
    vault: &Vault,
    path: &std::path::Path,
) -> Result<DirectoryObjectStore, Box<dyn std::error::Error>> {
    let store = DirectoryObjectStore::open(path, ObjectStoreLimits::default())?;
    let id = VaultSyncEngine::new(vault, &store).store_id()?;
    vault.add_store(StoreConfig::new(
        id,
        StoreLocation::Directory {
            path: path.to_path_buf(),
            cloud_folder: false,
        },
    ))?;
    Ok(store)
}

/// Round-level attempt, its finish and at most a handful of others.
const ROUND_EVENT_MAX_COUNT: usize = 8;

/// Count one device's new events after a daemon round and report violations.
fn check(
    name: &str,
    round: usize,
    vault: &Vault,
    store: &DirectoryObjectStore,
    last: &mut u64,
    lost_before: u64,
    failures: &mut Vec<String>,
) -> TestResult {
    let lost = vault.audit_status()?.lost_events_count - lost_before;
    let all = events(vault, store)?;
    // Decoding segments here is this test's own audited query, not the round's.
    let new: Vec<_> = all
        .iter()
        .filter(|e| e.sequence > *last && e.operation != AuditOperation::AuditQuery)
        .collect();
    *last = all.last().map_or(*last, |e| e.sequence);
    let summary = summary(&new);
    eprintln!(
        "{name} round {round}: {} events, lost {lost}: {summary:#?}",
        new.len()
    );
    let starts = new
        .iter()
        .filter(|e| {
            e.operation == AuditOperation::SyncPublish
                && e.event_kind == AuditEventKind::OperationStarted
                && e.parent_operation_id.is_none()
        })
        .count();
    let commits = new
        .iter()
        .filter(|e| e.event_kind == AuditEventKind::OperationCommitted)
        .count();
    if starts != 1 || commits > 1 || new.len() > ROUND_EVENT_MAX_COUNT || lost > 0 {
        failures.push(format!(
            "{name} round {round}: {} events, {starts} round starts, {lost} lost: {summary:?}",
            new.len()
        ));
    }
    Ok(())
}

#[test]
fn daemon_sync_rounds_produce_a_bounded_number_of_audit_events() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (a, b) = pair(tmp.path())?;
    b.set_role(cipherfs::core::Role::Partial)?;
    let store_path = tmp.path().join("store");
    std::fs::create_dir(&store_path)?;
    let a_store = attach(&a, &store_path)?;
    let b_store = attach(&b, &store_path)?;
    let (mut a_last, mut b_last) = (0, 0);
    let mut failures = Vec::new();
    for round in 0..4 {
        if round < 2 {
            for i in 0..48 {
                a.write_file(
                    &format!("dir{}/file{round}-{i}.txt", i % 4),
                    format!("body {round} {i}").as_bytes(),
                )?;
            }
        }
        let lost = a.audit_status()?.lost_events_count;
        daemon_round(&a, &a_store)?;
        check(
            "writer",
            round,
            &a,
            &a_store,
            &mut a_last,
            lost,
            &mut failures,
        )?;
        let lost = b.audit_status()?.lost_events_count;
        daemon_round(&b, &b_store)?;
        check(
            "reader",
            round,
            &b,
            &b_store,
            &mut b_last,
            lost,
            &mut failures,
        )?;
    }
    assert!(failures.is_empty(), "{failures:#?}");
    a.close()?;
    b.close()?;
    Ok(())
}

/// The real daemon service, with its store, content and recovery loops, stays
/// within the per-round bound while it idles after replicating a few dozen files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_background_service_idles_with_bounded_audit_events() -> TestResult {
    use cipherfs::sync::{BackgroundSync, BackgroundSyncOptions, StoreTarget};
    use std::sync::Arc;
    use std::time::Duration;
    let tmp = tempfile::tempdir()?;
    let (a, b) = pair(tmp.path())?;
    b.set_role(cipherfs::core::Role::Partial)?;
    let store_path = tmp.path().join("store");
    std::fs::create_dir(&store_path)?;
    let a_store = attach(&a, &store_path)?;
    let b_store = attach(&b, &store_path)?;
    for i in 0..48 {
        a.write_file(
            &format!("dir{}/file{i}.txt", i % 4),
            format!("body {i}").as_bytes(),
        )?;
    }
    daemon_round(&a, &a_store)?;
    let b = Arc::new(b);
    let options = BackgroundSyncOptions {
        audit_daemon: true,
        #[cfg(feature = "iroh-p2p")]
        relay: cipherfs::sync::RelayConfig::no_relay(),
        stores: vec![StoreTarget {
            creation_layout: None,
            name: "directory".into(),
            store: Arc::new(DirectoryObjectStore::open(
                &store_path,
                ObjectStoreLimits::default(),
            )?),
        }],
        poll_interval: Duration::from_millis(100),
        ..Default::default()
    };
    let background = BackgroundSync::start(
        b.clone(),
        options,
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await?;
    let rounds = 12;
    tokio::time::timeout(Duration::from_secs(60), async {
        while background.store_status()[0].successful_sync_count < rounds {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    background.shutdown().await?;
    let completed = background.store_status()[0].successful_sync_count;
    let status = b.audit_status()?;
    let all = events(&b, &b_store)?;
    let daemon: Vec<_> = all
        .iter()
        .filter(|e| e.operation != AuditOperation::AuditQuery)
        .collect();
    eprintln!(
        "{completed} rounds, {} events, lost {}: {:#?}",
        daemon.len(),
        status.lost_events_count,
        summary(&daemon)
    );
    assert_eq!(status.lost_events_count, 0);
    // Round attempts plus one recovery-claim and content-fetch attempt per wake.
    let bound = (completed as usize + 1) * ROUND_EVENT_MAX_COUNT;
    assert!(
        daemon.len() <= bound,
        "{} events for {completed} rounds: {:#?}",
        daemon.len(),
        summary(&daemon)
    );
    let commits = daemon
        .iter()
        .filter(|e| e.event_kind == AuditEventKind::OperationCommitted)
        .count();
    let attempts = daemon
        .iter()
        .filter(|e| e.event_kind == AuditEventKind::OperationStarted)
        .count();
    assert!(
        commits <= attempts,
        "{commits} commit events for {attempts} attempts"
    );
    a.close()?;
    Ok(())
}

/// A content backlog that cannot be filled costs one maintenance attempt per
/// wake, not a started/finished pair per waiting version.
#[test]
fn unfillable_content_backlog_adds_no_per_version_events() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (a, b) = pair(tmp.path())?;
    for i in 0..48 {
        a.write_file(&format!("file{i}.txt"), format!("body {i}").as_bytes())?;
    }
    for (_, bytes) in a.export_segments_since(&[])? {
        b.import_segment(&bytes)?;
    }
    let background = AuditContext::background(true);
    let mut last = 0;
    for wake in 0..3 {
        let report = background.run(|| {
            b.fetch_missing_content_with(&cipherfs::core::ContentFetchOptions::default())
        })?;
        assert!(report.queued_versions >= 48 && report.fetched_units == 0);
        b.flush_audit()?;
        let mut all = Vec::new();
        for (_, bytes) in b.local_audit_query_objects()? {
            all.extend(b.decode_audit_segment(&bytes)?.events);
        }
        let new: Vec<_> = all
            .iter()
            .filter(|e| e.sequence > last && e.operation == AuditOperation::Prefetch)
            .collect();
        last = all.iter().map(|e| e.sequence).max().unwrap_or(last);
        assert!(
            new.len() <= 3,
            "wake {wake} produced {} prefetch events: {:#?}",
            new.len(),
            summary(&new)
        );
    }
    a.close()?;
    b.close()?;
    Ok(())
}

fn audit_object_count(store: &DirectoryObjectStore) -> Result<usize, Box<dyn std::error::Error>> {
    let mut count = 0;
    let mut after = None;
    loop {
        let page = store.list("a/", after.as_deref(), 1000)?;
        count += page.entries.len();
        match page.next_after {
            Some(next) => after = Some(next),
            None => return Ok(count),
        }
    }
}

/// The serve deployment: store rounds every few seconds, one-shot CLI writes
/// routed through the owner's local API and a poller paging `only_local`.
/// None of them closes the open segment; it closes by age or size only, so a
/// lightly active device publishes about one `a/` object per minute.
#[test]
fn owner_rounds_and_routed_local_calls_share_one_open_segment() -> TestResult {
    use cipherfs::core::audit::{AuditEntryPoint, AuditIdentitySource, AuditMode};
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("v"), "pw")?;
    // Audit the local endpoint too, so the test measures what callers add.
    let mut config = vault.audit_config()?;
    config
        .mode_overrides
        .insert(AuditEntryPoint::LocalApi, AuditMode::BestEffort);
    vault.set_audit_config(config)?;
    std::fs::create_dir(root.path().join("store"))?;
    let store = attach(&vault, &root.path().join("store"))?;
    publishing_round(&vault, &store)?;
    let initial = audit_object_count(&store)?;
    let local = AuditContext::authenticated_local(b"owner-local-token-fixture", None);
    let (cli_calls, pages_per_poll) = (20, 3);
    for index in 0..cli_calls {
        local.run(|| vault.write_file(&format!("import/{index:02}"), b"routed put"))?;
        for _ in 0..pages_per_poll {
            let (page, infos) = local.run(|| vault.only_local_versions_info_page(1000, None))?;
            assert_eq!(page.entries.len(), infos.len());
        }
        publishing_round(&vault, &store)?;
    }
    assert_eq!(
        audit_object_count(&store)?,
        initial,
        "rounds, routed writes and status pages must not each close a segment"
    );
    vault.flush_audit()?;
    publishing_round(&vault, &store)?;
    assert_eq!(audit_object_count(&store)?, initial + 1);

    let all = events(&vault, &store)?;
    let local_started = |operation| {
        all.iter()
            .filter(|e| {
                e.actor.identity_source == AuditIdentitySource::LocalEndpoint
                    && e.operation == operation
                    && e.event_kind == AuditEventKind::OperationStarted
            })
            .count()
    };
    // One History attempt per page, not one Lookup per returned row.
    assert_eq!(
        local_started(AuditOperation::History),
        cli_calls * pages_per_poll
    );
    assert_eq!(local_started(AuditOperation::Lookup), 0);
    assert_eq!(local_started(AuditOperation::Write), cli_calls);
    Ok(())
}
