//! Format 1 cannot authorize physical store collection.
use cipherfs::core::{Error, Vault, index::StoreId};
use cipherfs::sync::{
    Fetch, ObjectName, ObjectPage, ObjectStore, ObjectStoreError, ObjectStoreLimits,
    ObjectStoreResult, PutResult, collect_store,
};
use std::{
    io::Read,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

struct NoAccessStore(AtomicU64);
impl NoAccessStore {
    fn access<T>(&self) -> ObjectStoreResult<T> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ObjectStoreError::Unsupported("GC probe transport access"))
    }
}
impl ObjectStore for NoAccessStore {
    fn limits(&self) -> ObjectStoreLimits {
        ObjectStoreLimits::default()
    }
    fn put(&self, _: &ObjectName, _: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.access()
    }
    fn get(&self, _: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.access()
    }
    fn list(&self, _: &str, _: Option<&str>, _: usize) -> ObjectStoreResult<ObjectPage> {
        self.access()
    }
    fn delete(&self, _: &ObjectName) -> ObjectStoreResult<()> {
        self.access()
    }
}

#[test]
fn deferred_finality_and_store_gc_cannot_delete_content() -> Result<(), Box<dyn std::error::Error>>
{
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    vault.write_file("object", b"retained content under an empty GC selection")?;
    assert!(
        vault
            .sign_finality_candidate(b"malformed candidate")
            .is_err()
    );
    assert!(vault.admit_finality_anchor(b"malformed proof").is_err());
    let store = NoAccessStore(AtomicU64::new(0));
    let report = collect_store(&vault, &store, StoreId([7; 16]), Default::default())?;
    assert_eq!(store.0.load(Ordering::SeqCst), 0);
    assert!(report.deferred && report.needs_anchored_plan);
    assert!(matches!(
        vault.store_gc_view(),
        Err(Error::PermissionDenied(_))
    ));
    let called = AtomicBool::new(false);
    let guarded: cipherfs::core::Result<Option<()>> =
        vault.with_store_gc_guard(&vault.local_frontier()?, &[], || {
            called.store(true, Ordering::SeqCst);
            Ok(())
        });
    assert!(matches!(guarded, Err(Error::PermissionDenied(_))));
    assert!(!called.load(Ordering::SeqCst));
    vault.close()?;
    let reopened = Vault::open(root.path(), "pw")?;
    let report = collect_store(&reopened, &store, StoreId([7; 16]), Default::default())?;
    assert!(report.deferred && report.needs_anchored_plan);
    assert_eq!(store.0.load(Ordering::SeqCst), 0);
    assert_eq!(
        reopened.read_file("object")?,
        b"retained content under an empty GC selection"
    );
    Ok(())
}

#[test]
fn store_gc_without_an_anchored_plan_has_no_transport_effects()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    vault.write_file("object", b"no inventory can authorize collection")?;
    let store = NoAccessStore(AtomicU64::new(0));
    let report = collect_store(&vault, &store, StoreId([8; 16]), Default::default())?;
    assert!(report.deferred && report.needs_anchored_plan);
    assert_eq!(store.0.load(Ordering::SeqCst), 0);
    vault.close()?;
    Ok(())
}
