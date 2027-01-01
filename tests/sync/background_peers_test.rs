//! Configured peers can be removed, and one node serves both loops and manual exchanges.
#![cfg(feature = "iroh-p2p")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cipherfs::core::Vault;
use cipherfs::sync::{BackgroundSync, BackgroundSyncOptions, RelayConfig};
use std::sync::Arc;
use tokio::time::{Duration, sleep, timeout};

fn local_options() -> BackgroundSyncOptions {
    BackgroundSyncOptions {
        relay: RelayConfig::no_relay(),
        poll_interval: Duration::from_millis(50),
        retry_min_interval: Duration::from_millis(50),
        retry_max_interval: Duration::from_millis(250),
        ..BackgroundSyncOptions::default()
    }
}

async fn wait_for(vault: &Vault, path: &str) {
    timeout(Duration::from_secs(60), async {
        while !vault.exists(path).unwrap() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{path} did not replicate"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_exchange_and_removed_peer_share_one_listening_node() {
    let temp = tempfile::tempdir().unwrap();
    let first = Arc::new(Vault::create(temp.path().join("first"), "password").unwrap());
    let second = Arc::new(
        {
            let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&first).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        temp.path().join("second"),
                        "password",
                        &bundle,
                        cipherfs::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap(),
    );
    let first_sync = BackgroundSync::start(
        first.clone(),
        local_options(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    let second_sync = BackgroundSync::start(
        second.clone(),
        local_options(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    let second_addr = second_sync.node_addr().await.unwrap();

    first.write_file("manual", b"one exchange").unwrap();
    let report = first_sync.synchronize(second_addr.clone()).await.unwrap();
    // The write and, when it changed, this device's sync position.
    assert!(report.uploaded_segments >= 1);
    assert!(second.exists("manual").unwrap());
    assert!(first_sync.status().await.is_empty());

    first_sync.add_peer(second_addr.clone()).await.unwrap();
    first.write_file("automatic", b"background").unwrap();
    first_sync.notify_change();
    wait_for(&second, "automatic").await;

    assert!(first_sync.remove_peer(second_addr.node_id));
    assert!(!first_sync.remove_peer(second_addr.node_id));
    assert!(first_sync.status().await.is_empty());
    // The peer still reaches this node after removal from the local loop list.
    second.write_file("incoming", b"served").unwrap();
    second_sync
        .synchronize(first_sync.node_addr().await.unwrap())
        .await
        .unwrap();
    assert!(first.exists("incoming").unwrap());

    first_sync.shutdown().await.unwrap();
    assert!(first_sync.synchronize(second_addr).await.is_err());
    second_sync.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_peer_exchanges_record_system_commit_facts_without_application_reads() {
    use cipherfs::core::audit::*;
    let temp = tempfile::tempdir().unwrap();
    let first = Arc::new(Vault::create(temp.path().join("first"), "password").unwrap());
    let pending = cipherfs::core::vault::PendingDevice::new("second").unwrap();
    let bundle = first.enroll_device(&pending.request().unwrap()).unwrap();
    let second = Arc::new(
        pending
            .complete(
                temp.path().join("second"),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap(),
    );
    for vault in [&first, &second] {
        let mut config = vault.audit_config().unwrap();
        config
            .mode_overrides
            .insert(AuditEntryPoint::DaemonBackground, AuditMode::Required);
        vault.set_audit_config(config).unwrap();
    }
    let mut options = local_options();
    options.audit_daemon = true;
    let first_sync = BackgroundSync::start(
        first.clone(),
        options.clone(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    let second_sync = BackgroundSync::start(
        second.clone(),
        options,
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    first
        .write_file("PRIVATE_PEER_PATH_CANARY", b"PRIVATE_PEER_BODY_CANARY")
        .unwrap();
    let info = first.get_file_info("PRIVATE_PEER_PATH_CANARY").unwrap();
    second_sync
        .synchronize(first_sync.node_addr().await.unwrap())
        .await
        .unwrap();
    assert!(second.exists("PRIVATE_PEER_PATH_CANARY").unwrap());
    // Stop the producers before taking the finite observation snapshot.
    first_sync.shutdown().await.unwrap();
    second_sync.shutdown().await.unwrap();
    let events: Vec<_> = second
        .local_audit_query_objects()
        .unwrap()
        .into_iter()
        .flat_map(|(_, bytes)| second.decode_audit_segment(&bytes).unwrap().events)
        .collect();
    let imported = events
        .iter()
        .find(|e| {
            e.operation == AuditOperation::SyncImport
                && e.event_kind == AuditEventKind::OperationCommitted
                && e.file_id == Some(info.file)
        })
        .unwrap();
    assert_eq!(imported.version_id, Some(info.version));
    assert_eq!(imported.actor.device, second.device_id().unwrap());
    assert_eq!(
        imported.actor.identity_source,
        AuditIdentitySource::SystemTask
    );
    assert_eq!(imported.operation_layer, AuditOperationLayer::Maintenance);
    assert_eq!(imported.purpose, AuditPurpose::Replication);
    assert!(!events.iter().any(|e| e.operation == AuditOperation::Read));
    assert!(!serde_json::to_string(&events).unwrap().contains("CANARY"));
}
