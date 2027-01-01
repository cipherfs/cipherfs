//! Background shutdown joins an admitted store worker before releasing its Vault.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::Vault;
use cipherfs::sync::{
    BackgroundSync, BackgroundSyncOptions, Fetch, ObjectName, ObjectPage, ObjectStore,
    ObjectStoreError, ObjectStoreLimits, ObjectStoreResult, PutResult, StoreTarget,
};
use std::{
    future::Future,
    io::Read,
    sync::{Arc, Condvar, Mutex},
    task::Poll,
};
use tokio::{
    sync::watch,
    time::{Duration, timeout},
};

struct GatedStore {
    entered: watch::Sender<bool>,
    released: Mutex<bool>,
    gate: Condvar,
}

impl GatedStore {
    fn fail<T>(&self) -> ObjectStoreResult<T> {
        self.entered.send_replace(true);
        let mut released = self.released.lock().unwrap();
        while !*released {
            released = self.gate.wait(released).unwrap();
        }
        Err(ObjectStoreError::Transport("private provider diagnostic"))
    }
}

impl ObjectStore for GatedStore {
    fn limits(&self) -> ObjectStoreLimits {
        ObjectStoreLimits::default()
    }
    fn put(&self, _: &ObjectName, _: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.fail()
    }
    fn get(&self, _: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.fail()
    }
    fn list(&self, _: &str, _: Option<&str>, _: usize) -> ObjectStoreResult<ObjectPage> {
        self.fail()
    }
    fn delete(&self, _: &ObjectName) -> ObjectStoreResult<()> {
        self.fail()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_store_workers_and_releases_every_owned_vault_clone() {
    let root = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::create(root.path().join("vault"), "password").unwrap());
    let (entered, mut observed) = watch::channel(false);
    let store = Arc::new(GatedStore {
        entered,
        released: Mutex::new(false),
        gate: Condvar::new(),
    });
    let options = BackgroundSyncOptions {
        #[cfg(feature = "iroh-p2p")]
        relay: cipherfs::sync::RelayConfig::no_relay(),
        stores: vec![StoreTarget {
            creation_layout: None,
            name: "fixture".into(),
            store: store.clone(),
        }],
        ..Default::default()
    };
    let background = BackgroundSync::start(
        vault.clone(),
        options,
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    timeout(Duration::from_secs(5), async {
        while !*observed.borrow_and_update() {
            observed.changed().await.unwrap();
        }
    })
    .await
    .expect("store exchange did not reach the gated transport");
    assert!(background.store_status()[0].is_syncing);
    let mut shutdown = Box::pin(background.shutdown());
    let poll = std::future::poll_fn(|context| Poll::Ready(shutdown.as_mut().poll(context))).await;
    assert!(
        matches!(poll, Poll::Pending),
        "shutdown acknowledged while the store worker still held the Vault"
    );
    assert!(Arc::strong_count(&vault) > 1);
    *store.released.lock().unwrap() = true;
    store.gate.notify_all();
    timeout(Duration::from_secs(5), shutdown)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        Arc::strong_count(&vault),
        1,
        "shutdown retained a worker or node Vault reference"
    );
    let status = background.store_status();
    assert!(!status[0].is_syncing);
    assert_eq!(status[0].last_sync_epoch_s, None);
    assert_eq!(
        status[0].last_error,
        Some(cipherfs::sync::BackgroundSyncErrorKind::Unavailable)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_configured_directory_fails_promptly_and_background_retry_restores_reads() {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    use cipherfs::sync::{DirectoryObjectStore, VaultSyncEngine, configured_background_stores};
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    std::fs::create_dir(&path).unwrap();
    let store = DirectoryObjectStore::open(&path, ObjectStoreLimits::default()).unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("partial").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = Arc::new(
        pending
            .complete(
                root.path().join("b"),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap(),
    );
    b.set_role(cipherfs::core::index::Role::Partial).unwrap();
    a.write_file("remote", b"restored directory ciphertext")
        .unwrap();
    // Finish fixture publication before taking the configured store offline.
    configure_test_store(&a, &store, false).unwrap();
    a.flush_pending_records().unwrap();
    VaultSyncEngine::new(&a, &store).synchronize().unwrap();
    a.flush_pending_records().unwrap();
    VaultSyncEngine::new(&a, &store).synchronize().unwrap();
    VaultSyncEngine::new(&b, &store).synchronize().unwrap();
    b.add_store(StoreConfig {
        creation_layout: None,
        name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
        credential_ref: None,
        id: cipherfs::core::StoreId::random(),
        location: StoreLocation::Directory {
            cloud_folder: false,
            path: path.clone(),
        },
    })
    .unwrap();
    let offline = root.path().join("offline");
    std::fs::rename(&path, &offline).unwrap();
    let background = BackgroundSync::start(
        b.clone(),
        BackgroundSyncOptions {
            stores: configured_background_stores(&b).unwrap(),
            #[cfg(feature = "iroh-p2p")]
            relay: cipherfs::sync::RelayConfig::no_relay(),
            retry_min_interval: Duration::from_millis(20),
            retry_max_interval: Duration::from_millis(100),
            ..Default::default()
        },
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    let started = std::time::Instant::now();
    assert!(matches!(
        b.read_file("remote"),
        Err(cipherfs::core::Error::ContentUnavailable)
    ));
    assert!(started.elapsed() < Duration::from_millis(100));
    assert_eq!(background.store_status().len(), 1);
    std::fs::rename(&offline, &path).unwrap();
    background.notify_change();
    timeout(Duration::from_secs(3), async {
        while background.store_status()[0].successful_sync_count == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("temporarily missing configured store was discarded");
    assert_eq!(
        b.read_file("remote").unwrap(),
        b"restored directory ciphertext"
    );
    background.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduled_epoch_rotation_runs_on_either_devices_background_store_loop() {
    use cipherfs::core::{Clock, VaultPolicy};
    use cipherfs::sync::{DirectoryObjectStore, VaultSyncEngine};
    use std::sync::atomic::{AtomicU64, Ordering};
    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    for rotate_on_b in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(1000)));
        let a =
            Arc::new(Vault::create_with_clock(root.path().join("a"), "pw", clock.clone()).unwrap());
        let pending = cipherfs::core::vault::PendingDevice::new("b").unwrap();
        let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
        let b = Arc::new(
            pending
                .complete(
                    root.path().join("b"),
                    "pw",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
                .unwrap(),
        );
        a.set_vault_policy(VaultPolicy {
            key_epoch_rotation_ms: cipherfs::core::DAY_MS,
            ..Default::default()
        })
        .unwrap();
        let store_path = root.path().join("store");
        std::fs::create_dir(&store_path).unwrap();
        let store = Arc::new(
            DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default()).unwrap(),
        );
        configure_test_store(&a, store.as_ref(), false).expect("configure store");
        VaultSyncEngine::new(&a, store.as_ref())
            .synchronize()
            .unwrap();
        configure_test_store(&b, store.as_ref(), false).expect("configure store");
        VaultSyncEngine::new(&b, store.as_ref())
            .synchronize()
            .unwrap();
        let original = a.current_epoch().unwrap();
        let (rotator, follower) = if rotate_on_b { (&b, &a) } else { (&a, &b) };
        let background = BackgroundSync::start(
            rotator.clone(),
            BackgroundSyncOptions {
                stores: vec![StoreTarget {
                    creation_layout: None,
                    name: "policy fixture".into(),
                    store: store.clone(),
                }],
                #[cfg(feature = "iroh-p2p")]
                relay: cipherfs::sync::RelayConfig::no_relay(),
                poll_interval: Duration::from_millis(25),
                ..Default::default()
            },
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        clock.0.store(86_401_000, Ordering::SeqCst);
        background.notify_change();
        timeout(Duration::from_secs(10), async {
            while rotator.current_epoch().unwrap() == original
                || background.store_status()[0].successful_sync_count == 0
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("background loop did not rotate the due epoch");
        background.shutdown().await.unwrap();
        configure_test_store(&follower, store.as_ref(), false).expect("configure store");
        VaultSyncEngine::new(follower, store.as_ref())
            .synchronize()
            .unwrap();
        assert_eq!(
            follower.current_epoch().unwrap(),
            rotator.current_epoch().unwrap()
        );
        assert!(
            follower
                .has_epoch_key(rotator.current_epoch().unwrap())
                .unwrap()
        );
        assert_eq!(
            follower.vault_policy().unwrap(),
            rotator.vault_policy().unwrap()
        );
        assert!(!follower.rotate_epoch_if_due().unwrap());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_notice_maintenance_runs_without_any_store_or_peer() {
    use cipherfs::core::{Clock, RecoveryDecision};
    use std::sync::atomic::{AtomicU64, Ordering};
    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    let root = tempfile::tempdir().unwrap();
    let start_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_700_000_000_000, |d| d.as_millis() as u64);
    let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
    let a = Arc::new(Vault::create_with_clock(root.path().join("a"), "pw", clock.clone()).unwrap());
    let key = a.set_up_recovery_key().unwrap();
    let r = Arc::new(
        Vault::join_with_recovery_key(
            root.path().join("r"),
            "pw",
            "r",
            &a.init_info().unwrap(),
            &key,
            &a.recovery_join_objects(cipherfs::core::LogicalArtifactLimits::default())
                .unwrap(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap(),
    );
    r.set_clock(clock.clone()).unwrap();
    let claim = r.recovery_claim().unwrap();
    let options = || BackgroundSyncOptions {
        maintenance: cipherfs::sync::StoreMaintenanceOptions {
            recovery_notice_management_enabled: true,
            ..Default::default()
        },
        #[cfg(feature = "iroh-p2p")]
        relay: cipherfs::sync::RelayConfig::no_relay(),
        poll_interval: Duration::from_millis(25),
        ..Default::default()
    };
    let recovered = BackgroundSync::start(
        r.clone(),
        options(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    clock.0.fetch_add(7 * 86_400_000, Ordering::SeqCst);
    recovered.notify_change();
    timeout(Duration::from_secs(10), async {
        while !r.recovery_claims().unwrap()[0].activated {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no-target background did not activate the claim");
    recovered.shutdown().await.unwrap();
    let mut pending = r
        .export_segments_since(&[])
        .unwrap()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect::<Vec<_>>();
    for _ in 0..20 {
        let before = pending.len();
        pending.retain(|bytes| {
            matches!(
                a.import_segment(bytes).unwrap(),
                cipherfs::core::ImportOutcome::Deferred { .. }
            )
        });
        if pending.len() == before {
            break;
        }
    }
    assert!(!pending.is_empty());
    let owner = BackgroundSync::start(
        a.clone(),
        options(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        a.recovery_claims().unwrap()[0].decision,
        RecoveryDecision::Pending
    );
    clock.0.fetch_add(7 * 86_400_000, Ordering::SeqCst);
    owner.notify_change();
    timeout(Duration::from_secs(10), async {
        while a.recovery_claims().unwrap()[0].decision != RecoveryDecision::Accepted {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("held activation prevented no-target automatic acceptance");
    owner.shutdown().await.unwrap();
    assert_eq!(a.recovery_claims().unwrap()[0].claim, claim);
    assert!(!a.recovery_claims().unwrap()[0].objected);
}
