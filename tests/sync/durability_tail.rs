//! Explicit replication waits seal the ordinary producer tail at default ages.
#![cfg(feature = "iroh-p2p")]
#![allow(clippy::unwrap_used)]
#[path = "support/configured_store.rs"]
mod configured_store;
use cipherfs::core::{DurabilityRequirement, Role, Vault};
use cipherfs::sync::{
    BackgroundSyncOptions, DirectoryObjectStore, ObjectStoreLimits, StoreTarget, SyncedVault,
};
use configured_store::configure_test_store;
use std::sync::Arc;

#[tokio::test]
async fn full_device_wait_moves_each_pack_to_local_volumes_without_a_store()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let core = Vault::create(root.path(), "pw")?;
    let client = SyncedVault::new(core.clone());
    let requirement = DurabilityRequirement::FullDevices { count: 1 };
    for key in [b"first", b"other"] {
        let receipt = core.put_object(key, b"body awaiting the Full volume")?;
        assert!(core.staged_bytes()? > 0);
        let before = core.version_durability(&receipt.version)?;
        assert!(before.local_present);
        assert!(before.full_devices.is_empty());
        let status = client
            .wait_for_durability(receipt.version, requirement, 5_000)
            .await?;
        assert_eq!(status.full_devices, [core.device_id()?]);
        assert_eq!(core.staged_bytes()?, 0);
        assert_eq!(core.cached_content_bytes()?, 0);
    }
    client.close().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_wait_publishes_the_default_small_tail_without_manual_sync() {
    let root = tempfile::tempdir().unwrap();
    let core = Vault::create(root.path().join("vault"), "pw").unwrap();
    core.set_role(Role::Partial).unwrap();
    assert_eq!(
        core.write_options()
            .unwrap()
            .remote_packs
            .pack_flush_max_age_ms,
        3_600_000
    );
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path).unwrap();
    let store =
        Arc::new(DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default()).unwrap());
    let client = SyncedVault::new(core.clone());
    client
        .enable_sync(BackgroundSyncOptions {
            #[cfg(feature = "iroh-p2p")]
            relay: cipherfs::sync::RelayConfig::no_relay(),
            stores: vec![StoreTarget {
                creation_layout: None,
                name: "default-tail".into(),
                store,
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let receipt = core
        .put_object(b"small\0tail", b"explicit store barrier")
        .unwrap();
    let status = client
        .wait_for_durability(receipt.version, DurabilityRequirement::Store, 5_000)
        .await
        .unwrap();
    assert!(status.satisfies(DurabilityRequirement::Store));
    assert!(!status.stores.is_empty());
    assert!(
        std::fs::read_dir(store_path.join("p"))
            .unwrap()
            .next()
            .is_some()
    );
    assert_eq!(
        core.get_object(b"small\0tail").unwrap(),
        b"explicit store barrier"
    );
    client.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_wait_returns_without_sealing_the_pending_tail()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let core = Vault::create(root.path(), "pw")?;
    let client = SyncedVault::new(core.clone());
    let receipt = core.put_object(b"local-wait", b"local durable receipt")?;
    let status = client
        .wait_for_durability(receipt.version, DurabilityRequirement::Local, 5_000)
        .await?;
    assert!(status.satisfies(DurabilityRequirement::Local));
    assert_eq!(core.pending_record_count()?, 1);
    client.close().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_full_device_wait_returns_after_the_other_device_reads_content()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;
    let root = tempfile::tempdir()?;
    let writer = Vault::create(root.path().join("writer"), "pw")?;
    let pending = cipherfs::core::vault::PendingDevice::new("full-reader")?;
    let bundle = writer.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        root.path().join("reader"),
        "pw",
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    for (_, bytes) in writer.export_segments_since(&[])? {
        reader.import_segment(&bytes)?;
    }
    reader.set_role(Role::Full)?;
    let directory = root.path().join("store");
    std::fs::create_dir(&directory)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &directory,
        ObjectStoreLimits::default(),
    )?);
    configure_test_store(&writer, store.as_ref(), false)?;
    configure_test_store(&reader, store.as_ref(), false)?;
    let options = || BackgroundSyncOptions {
        relay: cipherfs::sync::RelayConfig::no_relay(),
        stores: vec![StoreTarget {
            creation_layout: None,
            name: "two-full-devices".into(),
            store: store.clone(),
        }],
        poll_interval: Duration::from_millis(50),
        ..Default::default()
    };
    let author = SyncedVault::new(writer.clone());
    let follower = SyncedVault::new(reader.clone());
    author.enable_sync(options()).await?;
    follower.enable_sync(options()).await?;
    let receipt = writer.put_object(b"two-device-wait", b"two full devices hold these bytes")?;
    let requirement = DurabilityRequirement::FullDevices { count: 2 };
    let status = author
        .wait_for_durability(receipt.version, requirement, 60_000)
        .await?;
    assert!(status.satisfies(requirement));
    assert_eq!(
        reader.get_object(b"two-device-wait")?,
        b"two full devices hold these bytes"
    );
    follower.close().await?;
    author.close().await?;
    Ok(())
}
