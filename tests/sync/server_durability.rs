//! Exact-version durability requires authenticated content confirmation.
#![cfg(feature = "iroh-p2p")]
#![allow(clippy::unwrap_used)]
use cipherfs::core::{ContentType, DurabilityRequirement, ImportOutcome, Role, Vault};
use cipherfs::sync::{DirectoryObjectStore, DurabilityWaitError, ObjectStoreLimits, SyncedVault};
use std::{future::Future, sync::Arc};

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;
#[path = "server_durability/dependencies.rs"]
mod dependencies;
fn import(a: &Vault, b: &Vault) {
    let frontier: Vec<_> = b
        .local_frontier()
        .unwrap()
        .iter()
        .map(|f| (f.device, f.seq))
        .collect();
    let mut pending = a.export_segments_since(&frontier).unwrap();
    while !pending.is_empty() {
        let before = pending.len();
        pending.retain(|(_, bytes)| {
            matches!(
                b.import_segment(bytes).unwrap(),
                ImportOutcome::Deferred { .. }
            )
        });
        assert!(pending.len() < before);
    }
}
struct Source(Vault);
impl cipherfs::core::storage::CiphertextSource for Source {
    fn fetch_ciphertext(&self, hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
        let hash = hash
            .try_into()
            .map_err(|_| cipherfs::core::Error::Corrupted("Invalid ciphertext identity".into()))?;
        self.0.get_cached_ciphertext(hash)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_object_local_wait_preserves_the_exact_overwritten_receipt() {
    let root = tempfile::tempdir().unwrap();
    let core = Vault::create(root.path(), "pw").unwrap();
    let client = SyncedVault::new(core.clone());
    let receipt = core.put_object(b"local\0/key", b"first raw body").unwrap();
    client.notify_change();
    core.put_object(b"local\0/key", b"later body").unwrap();
    let status = client
        .wait_for_durability(receipt.version, DurabilityRequirement::Local, 1000)
        .await
        .unwrap();
    assert_eq!(status.version, receipt.version);
    assert!(status.local_present);
    assert!(status.stores.is_empty());
    assert_ne!(
        core.head_object(b"local\0/key").unwrap().version,
        receipt.version
    );
    let mut first = Vec::new();
    core.read_version_to_writer(&receipt.version, &mut first)
        .unwrap();
    assert_eq!(first, b"first raw body");
    client.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_object_store_wait_requires_real_body_and_metadata_publication() {
    let root = tempfile::tempdir().unwrap();
    let core = Vault::create(root.path().join("vault"), "pw").unwrap();
    let client = SyncedVault::new(core.clone());
    let receipt = core
        .put_object(b"store\0/key", b"raw store barrier")
        .unwrap();
    assert!(matches!(
        client
            .wait_for_durability(receipt.version, DurabilityRequirement::Store, 10)
            .await,
        Err(DurabilityWaitError::Timeout { .. })
    ));
    std::fs::create_dir(root.path().join("store")).unwrap();
    let store = Arc::new(
        DirectoryObjectStore::open(root.path().join("store"), ObjectStoreLimits::default())
            .unwrap(),
    );
    configure_test_store(&core, store.as_ref(), false).unwrap();
    client.synchronize_store(store).await.unwrap();
    let status = client
        .wait_for_durability(receipt.version, DurabilityRequirement::Store, 1000)
        .await
        .unwrap();
    assert_eq!(status.version, receipt.version);
    assert!(!status.stores.is_empty());
    assert_eq!(
        core.get_object(b"store\0/key").unwrap(),
        b"raw store barrier"
    );
    client.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_object_full_wait_excludes_cold_partial_and_revoked_members() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "pw").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("raw replica").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(root.path().join("b"), "pw", &bundle, Default::default())
        .unwrap();
    let client = SyncedVault::new(a.clone());
    let receipt = a
        .put_object(b"replica\0/key", b"raw replica barrier")
        .unwrap();
    a.publish_sync_position().unwrap();
    import(&a, &b);
    b.publish_sync_position().unwrap();
    import(&b, &a);
    let target = DurabilityRequirement::FullDevices { count: 2 };
    assert!(matches!(
        client
            .wait_for_durability(receipt.version, target, 10)
            .await,
        Err(DurabilityWaitError::Timeout { .. })
    ));
    a.flush_remote_pack(true).unwrap();
    a.flush_pending_records().unwrap();
    import(&a, &b);
    b.add_content_source(Arc::new(Source(a.clone()))).unwrap();
    b.fetch_missing_content().unwrap();
    b.publish_sync_position().unwrap();
    import(&b, &a);
    let status = client
        .wait_for_durability(receipt.version, target, 1000)
        .await
        .unwrap();
    assert_eq!(status.version, receipt.version);
    assert_eq!(status.full_devices.len(), 2);
    b.set_role(Role::Partial).unwrap();
    import(&b, &a);
    assert_eq!(
        a.version_durability(&receipt.version)
            .unwrap()
            .full_devices
            .len(),
        1
    );
    b.set_role(Role::Full).unwrap();
    import(&b, &a);
    a.revoke_device(b.device_id().unwrap()).unwrap();
    assert_eq!(
        a.version_durability(&receipt.version)
            .unwrap()
            .full_devices
            .len(),
        1
    );
    client.close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_barrier_waits_for_body_confirmation_and_timeout_keeps_exact_commit() {
    let root = tempfile::tempdir().unwrap();
    let core = Vault::create(root.path().join("vault"), "pw").unwrap();
    let client = SyncedVault::new(core.clone());
    let version = client
        .put_from_reader_version("key", b"first".as_slice(), ContentType::Detect)
        .await
        .unwrap();
    let file = core.head("key").unwrap().file;
    client
        .put_file_id_from_reader(file, b"later".as_slice(), ContentType::Detect)
        .await
        .unwrap();
    let mut selected = Vec::new();
    client
        .get_file_id_range_to_writer(file, 1, 3, &mut selected)
        .await
        .unwrap();
    assert_eq!(selected, b"ate");
    client.pin_file(file).await.unwrap();
    assert_eq!(
        client.server_cache_policy().await.unwrap().pinned_files,
        vec![file]
    );
    assert!(client.unpin_file(file).await.unwrap());
    assert!(matches!(
        client
            .wait_for_durability(version, DurabilityRequirement::Store, 10)
            .await,
        Err(DurabilityWaitError::Timeout { .. })
    ));
    let mut old = Vec::new();
    core.read_version_to_writer(&version, &mut old).unwrap();
    assert_eq!(old, b"first");
    let mut wait =
        Box::pin(client.wait_for_durability(version, DurabilityRequirement::Store, 5000));
    let first_poll =
        std::future::poll_fn(|cx| std::task::Poll::Ready(wait.as_mut().poll(cx))).await;
    assert!(first_poll.is_pending());
    std::fs::create_dir(root.path().join("store")).unwrap();
    let store = Arc::new(
        DirectoryObjectStore::open(root.path().join("store"), ObjectStoreLimits::default())
            .unwrap(),
    );
    configure_test_store(&core, store.as_ref(), false).unwrap();
    client.synchronize_store(store).await.unwrap();
    let confirmation = wait.await.unwrap();
    assert!(!confirmation.stores.is_empty());
    assert_eq!(confirmation.version, version);
    client.close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_barrier_excludes_index_only_partial_and_revoked_devices() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "pw").unwrap();
    a.set_role(Role::Full).unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("replica").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join("b"),
            "pw",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    b.set_role(Role::Full).unwrap();
    import(&b, &a);
    let client = SyncedVault::new(a.clone());
    let version = client
        .put_from_reader_version("key", b"body confirmation".as_slice(), ContentType::Detect)
        .await
        .unwrap();
    a.publish_sync_position().unwrap();
    import(&a, &b);
    b.publish_sync_position().unwrap();
    import(&b, &a);
    let requirement = DurabilityRequirement::FullDevices { count: 2 };
    assert_eq!(
        a.version_durability(&version).unwrap().full_devices.len(),
        0
    );
    assert!(matches!(
        client.wait_for_durability(version, requirement, 10).await,
        Err(DurabilityWaitError::Timeout { .. })
    ));
    a.flush_remote_pack(true).unwrap();
    a.flush_pending_records().unwrap();
    import(&a, &b);
    b.add_content_source(Arc::new(Source(a.clone()))).unwrap();
    b.fetch_missing_content().unwrap();
    b.publish_sync_position().unwrap();
    import(&b, &a);
    assert_eq!(
        client
            .wait_for_durability(version, requirement, 1000)
            .await
            .unwrap()
            .full_devices
            .len(),
        2
    );
    b.set_role(Role::Partial).unwrap();
    import(&b, &a);
    assert_eq!(
        a.version_durability(&version).unwrap().full_devices.len(),
        1
    );
    b.set_role(Role::Full).unwrap();
    import(&b, &a);
    a.revoke_device(b.device_id().unwrap()).unwrap();
    assert_eq!(
        a.version_durability(&version).unwrap().full_devices.len(),
        1
    );
    assert!(
        client
            .wait_for_durability(
                version,
                DurabilityRequirement::FullDevices { count: 0 },
                100
            )
            .await
            .is_err()
    );
    client.close().await.unwrap();
}
