//! A Full device with a store and a Partial peer must not seal index segments while idle.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(all(feature = "work-metrics", feature = "iroh-p2p"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cipherfs::core::{LogicalArtifactLimits, Role, Vault, vault::PendingDevice};
use cipherfs::sync::{
    BackgroundSync, BackgroundSyncOptions, DirectoryObjectStore, ObjectStore, StoreTarget,
};
use std::sync::Arc;
use tokio::time::{Duration, sleep};

fn options(store: Option<Arc<dyn ObjectStore>>) -> BackgroundSyncOptions {
    BackgroundSyncOptions {
        relay: cipherfs::sync::RelayConfig::no_relay(),
        poll_interval: Duration::from_secs(1),
        retry_min_interval: Duration::from_millis(50),
        retry_max_interval: Duration::from_millis(250),
        stores: store
            .map(|store| StoreTarget {
                creation_layout: None,
                name: "full".into(),
                store,
            })
            .into_iter()
            .collect(),
        ..BackgroundSyncOptions::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_paired_devices_seal_no_index_segments() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("cipherfs::core::work_metrics=trace")
        .with_test_writer()
        .try_init();
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("store")).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(
        DirectoryObjectStore::open(temp.path().join("store"), Default::default()).unwrap(),
    );
    let first = Arc::new(Vault::create(temp.path().join("first"), "password").unwrap());
    let pending = PendingDevice::new("second").unwrap();
    let bundle = first.enroll_device(&pending.request().unwrap()).unwrap();
    let second = Arc::new(
        pending
            .complete(
                temp.path().join("second"),
                "password",
                &bundle,
                LogicalArtifactLimits::default(),
            )
            .unwrap(),
    );
    second.set_role(Role::Partial).unwrap();
    let first_sync = BackgroundSync::start(
        first.clone(),
        options(Some(store.clone())),
        LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    let second_sync = BackgroundSync::start(
        second.clone(),
        options(None),
        LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    first_sync
        .add_peer(second_sync.node_addr().await.unwrap())
        .await
        .unwrap();
    second_sync
        .add_peer(first_sync.node_addr().await.unwrap())
        .await
        .unwrap();
    for index in 0..5 {
        first
            .write_file(&format!("file-{index}"), b"converge")
            .unwrap();
        first_sync.notify_change();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !second.exists("file-4").unwrap() {
        assert!(std::time::Instant::now() < deadline, "did not replicate");
        sleep(Duration::from_millis(100)).await;
    }
    // Let position records and the pending tail settle before observing.
    sleep(Duration::from_secs(15)).await;

    let frontier = |vault: &Vault| {
        vault
            .local_frontier()
            .unwrap()
            .into_iter()
            .map(|reference| (reference.device, reference.seq))
            .collect::<Vec<_>>()
    };
    let before = (frontier(&first), frontier(&second));
    let measurement = cipherfs::core::work_metrics::WorkMeasurement::begin().unwrap();
    for round in 0..6 {
        sleep(Duration::from_secs(10)).await;
        eprintln!(
            "round {round}: {:?} {:?}",
            frontier(&first).iter().map(|f| f.1).collect::<Vec<_>>(),
            frontier(&second).iter().map(|f| f.1).collect::<Vec<_>>()
        );
    }
    let counters = measurement.finish();
    let after = (frontier(&first), frontier(&second));

    first_sync.shutdown().await.unwrap();
    second_sync.shutdown().await.unwrap();
    assert_eq!(
        (counters.segment_seal_wait, counters.segment_seal_size),
        (0, 0),
        "idle devices sealed index segments: {counters:?}"
    );
    let advanced =
        |a: &[(_, u64)], b: &[(_, u64)]| -> u64 { a.iter().zip(b).map(|(x, y)| y.1 - x.1).sum() };
    let allowed = counters.segment_seal_idle + counters.segment_seal_max_age;
    assert!(
        advanced(&before.0, &after.0) <= allowed && advanced(&before.1, &after.1) <= allowed,
        "idle devices advanced frontiers beyond idle/max_age seals: {before:?} {after:?}"
    );
}
