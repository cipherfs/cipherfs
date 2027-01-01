//! Concurrent enrollment and revocation through a real directory store.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::Vault;
use cipherfs::core::index::{ObjectName, segment};
use cipherfs::core::vault::PendingDevice;
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStore, ObjectStoreLimits, SyncReport, VaultSyncEngine,
    register_store_content_source,
};
use std::path::Path;
use std::sync::Arc;

fn enroll(root: &Path, name: &str, manager: &Vault) -> Vault {
    let pending = PendingDevice::new(name).unwrap();
    let bundle = manager.enroll_device(&pending.request().unwrap()).unwrap();
    pending
        .complete(
            root.join(name),
            "pw",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap()
}

fn sync(vault: &Vault, store: &dyn ObjectStore) -> SyncReport {
    // Membership fixtures explicitly wait for both metadata and pack publication.
    let options = vault.write_options().unwrap();
    let mut publishing = options.clone();
    publishing.publisher.publish_window_ms = 0;
    vault.set_write_options(publishing).unwrap();
    vault.flush_pending_records().unwrap();
    configure_test_store(&vault, store, false).expect("configure store");
    let result = VaultSyncEngine::new(vault, store).synchronize();
    assert!(
        result.is_ok(),
        "{} synchronization failed: {result:?}",
        vault.device_name().unwrap()
    );
    vault.set_write_options(options).unwrap();
    result.unwrap()
}

#[test]
fn concurrent_enrollment_gets_missing_epoch_on_next_store_sync() {
    concurrent_enrollment();
}

fn concurrent_enrollment() {
    let root = tempfile::tempdir().unwrap();
    let (x, recovery) = Vault::create_with_recovery_key(root.path().join("x"), "pw").unwrap();
    let y = enroll(root.path(), "y", &x);
    let w = enroll(root.path(), "w", &x);
    x.write_file("old", b"ciphertext before revocation")
        .unwrap();
    let fixture = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .map(|path| path.join("concurrent-enrollment"));
    let path = fixture.as_deref().unwrap_or(root.path()).join("store");
    std::fs::create_dir_all(&path).unwrap();
    let store = Arc::new(DirectoryObjectStore::open(&path, ObjectStoreLimits::default()).unwrap());
    sync(&x, store.as_ref());
    sync(&y, store.as_ref());
    sync(&w, store.as_ref());
    let old_epoch = y.current_epoch().unwrap();
    let epoch = x.revoke_device(w.device_id().unwrap()).unwrap();
    assert_ne!(epoch, old_epoch);
    // Y has not received the revocation and legitimately approves Z with old keys.
    let z = enroll(root.path(), "z", &y);
    assert_eq!(z.current_epoch().unwrap(), old_epoch);
    x.write_file("current", b"ciphertext after revocation")
        .unwrap();
    sync(&x, store.as_ref());
    sync(&y, store.as_ref());
    sync(&x, store.as_ref());
    assert!(x.is_member(&z.device_id().unwrap()).unwrap());
    assert!(!x.is_member(&w.device_id().unwrap()).unwrap());
    assert_eq!(x.current_epoch().unwrap(), epoch);
    assert!(z.is_member(&z.device_id().unwrap()).unwrap());
    assert!(!z.has_epoch_key(epoch).unwrap());
    register_store_content_source(&z, store.clone()).unwrap();
    let report = sync(&z, store.as_ref());
    assert_eq!(
        report.pending_segments, 0,
        "legal concurrent enrollment must acquire missing epoch keys within one sync"
    );
    assert_eq!(z.current_epoch().unwrap(), epoch);
    assert!(z.has_epoch_key(old_epoch).unwrap());
    assert!(z.has_epoch_key(epoch).unwrap());
    assert!(z.is_member(&z.device_id().unwrap()).unwrap());
    assert_eq!(
        z.read_file("current").unwrap(),
        b"ciphertext after revocation"
    );
    assert_eq!(z.read_file("old").unwrap(), b"ciphertext before revocation");
    z.write_file("from-z", b"new epoch write").unwrap();
    let own = z.device_id().unwrap();
    let (_, last) = z
        .export_segments_since(&[])
        .unwrap()
        .into_iter()
        .filter(|(name, _)| matches!(name, ObjectName::Segment { device, .. } if *device == own))
        .next_back()
        .unwrap();
    assert_eq!(segment::peek_header(&last).unwrap().epoch, epoch);
    sync(&z, store.as_ref());
    register_store_content_source(&x, store.clone()).unwrap();
    sync(&x, store.as_ref());
    assert_eq!(x.read_file("from-z").unwrap(), b"new epoch write");
    sync(&w, store.as_ref());
    assert!(!w.is_member(&w.device_id().unwrap()).unwrap());
    assert!(!w.has_epoch_key(epoch).unwrap());
    assert!(w.write_file("revoked", b"must fail").is_err());
    assert!(w.read_file("current").is_err());
    for _ in 0..3 {
        sync(&x, store.as_ref());
        sync(&y, store.as_ref());
        sync(&z, store.as_ref());
    }
    let frontier = z.local_frontier().unwrap();
    let stable = sync(&z, store.as_ref());
    assert_eq!(stable.uploaded_segments, 0);
    assert_eq!(stable.applied_segments, 0);
    assert_eq!(z.local_frontier().unwrap(), frontier);
    drop(z);
    let z = Vault::open(root.path().join("z"), "pw").unwrap();
    assert_eq!(z.current_epoch().unwrap(), epoch);
    assert_eq!(
        z.read_file("current").unwrap(),
        b"ciphertext after revocation"
    );
    z.write_file("after-reopen", b"persisted keys").unwrap();
    if let Some(fixture) = fixture {
        sync(&z, store.as_ref());
        sync(&x, store.as_ref());
        assert_eq!(x.read_file("after-reopen").unwrap(), b"persisted keys");
        let report = x
            .export_plaintext(fixture.join("plaintext"), Default::default())
            .unwrap();
        assert!(report.missing_content.is_empty());
        std::fs::write(
            fixture.join("recovery-key.txt"),
            recovery.to_text().expose_secret(),
        )
        .unwrap();
        let init = serde_json::json!({
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": x.init_info().unwrap().trust_anchor,
            "stores": [],
        });
        std::fs::write(
            fixture.join("init-info.json"),
            serde_json::to_vec_pretty(&init).unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn initial_epoch_recovery_ratification_converges_without_key_repairs() {
    let root = tempfile::tempdir().unwrap();
    let (manager, recovery) =
        Vault::create_with_recovery_key(root.path().join("manager"), "pw").unwrap();
    let path = root.path().join("store");
    std::fs::create_dir(&path).unwrap();
    let store = DirectoryObjectStore::open(&path, ObjectStoreLimits::default()).unwrap();
    sync(&manager, &store);
    let recovered = Vault::join_with_recovery_key(
        root.path().join("recovered"),
        "pw",
        "recovered",
        &manager.init_info().unwrap(),
        &recovery,
        &manager
            .recovery_join_objects(cipherfs::core::LogicalArtifactLimits::default())
            .unwrap(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .unwrap();
    for _ in 0..3 {
        sync(&recovered, &store);
        sync(&manager, &store);
    }
    sync(&recovered, &store);
    assert!(
        !recovered
            .list_devices()
            .unwrap()
            .iter()
            .any(|member| member.is_self && member.recovery_pending)
    );
    let frontier = manager.local_frontier().unwrap();
    // Recovery setup opens the epoch after the initial one in the author's
    // second segment; ratification then moves it no further.
    let epoch = manager.current_epoch().unwrap();
    assert_ne!(epoch, cipherfs::core::index::KeyEpoch([0; 32]));
    for _ in 0..3 {
        assert_eq!(manager.repair_member_epoch_keys().unwrap(), 0);
        let report = sync(&manager, &store);
        assert_eq!(report.uploaded_segments, 0);
        assert_eq!(report.applied_segments, 0);
        assert_eq!(manager.local_frontier().unwrap(), frontier);
        assert_eq!(manager.current_epoch().unwrap(), epoch);
    }
}
