//! Cancelling a background transport releases its admitted audit work before key revocation.
#![cfg(feature = "sync")]
#![allow(clippy::unwrap_used)]

use axum::extract::State;
use cipherfs::core::{
    LogicalArtifactLimits, ObjectName, Vault,
    audit::{AuditConfig, AuditEntryPoint, AuditMode},
    vault::StagedWrite,
};
use cipherfs::serve::AppState;
use cipherfs::sync::{
    BackgroundSync, BackgroundSyncOptions, DirectoryObjectStore, ObjectStoreLimits,
    object_store::{Fetch, ObjectPage, ObjectStore, ObjectStoreResult, PutResult},
    stores::StoreTarget,
};
use std::{io::Read, sync::Arc};

struct TransportWithAdmittedWrite {
    inner: DirectoryObjectStore,
    pending: std::sync::Mutex<Option<StagedWrite>>,
}

impl ObjectStore for TransportWithAdmittedWrite {
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn cancel_pending(&self) {
        self.pending.lock().unwrap().take();
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.inner.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner.list(prefix, after, size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logout_cancels_background_work_before_closing_its_audit_owner() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "public-shutdown-fixture").unwrap();
    let mut audit = AuditConfig {
        shutdown_timeout_ms: 100,
        ..AuditConfig::default()
    };
    audit
        .mode_overrides
        .insert(AuditEntryPoint::Core, AuditMode::Required);
    vault.set_audit_config(audit).unwrap();
    std::fs::create_dir(root.path().join("store")).unwrap();
    let store = Arc::new(TransportWithAdmittedWrite {
        inner: DirectoryObjectStore::open(root.path().join("store"), ObjectStoreLimits::default())
            .unwrap(),
        pending: std::sync::Mutex::new(Some(vault.prepare_write("cancelled").unwrap())),
    });
    let background = BackgroundSync::start(
        Arc::new(vault.clone()),
        BackgroundSyncOptions {
            stores: vec![StoreTarget {
                creation_layout: None,
                name: "cancellable".into(),
                store: store.clone(),
            }],
            ..BackgroundSyncOptions::default()
        },
        LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    let state = AppState::new(path.clone());
    *state.vault.lock().await = Some(vault);
    state.sync_state.lock().await.background = Some(Arc::new(background));
    let result = cipherfs::serve::auth::logout(State(state.clone())).await;
    assert!(
        result.is_ok(),
        "Shutdown revoked keys before cancelling admitted background work: {result:?}"
    );
    assert!(store.pending.lock().unwrap().is_none());
    drop(store);
    drop(state);
    let reopened = Vault::open(path, "public-shutdown-fixture").unwrap();
    assert!(!reopened.exists("cancelled").unwrap());
    // The short budget above tests logout ordering. Cleanup uses the standard
    // deadline after every behavior assertion, rather than timing a fresh spool.
    let mut cleanup = reopened.audit_config().unwrap();
    cleanup.shutdown_timeout_ms = AuditConfig::default().shutdown_timeout_ms;
    reopened.set_audit_config(cleanup).unwrap();
    reopened.close().unwrap();
}
