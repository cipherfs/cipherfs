#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::Vault;
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectPage, ObjectStore, ObjectStoreLimits,
    ObjectStoreResult, PutResult, StoreMaintenanceOptions, VaultSyncEngine,
};
use std::{
    io::Read,
    sync::atomic::{AtomicBool, Ordering},
};

struct GlobalConfirmationStore {
    inner: DirectoryObjectStore,
    uploaded: AtomicBool,
}
impl ObjectStore for GlobalConfirmationStore {
    fn index_container_target_bytes(&self) -> u64 {
        self.inner.index_container_target_bytes()
    }
    fn index_appendable(&self) -> bool {
        self.inner.index_appendable()
    }
    fn append_index(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<cipherfs::sync::IndexAppendReport> {
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<cipherfs::sync::IndexTail>> {
        self.inner.list_index_tails()
    }
    fn read_index_tail(&self, tail: &cipherfs::sync::IndexTail) -> ObjectStoreResult<Fetch> {
        self.inner.read_index_tail(tail)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn requires_upload_confirmation(&self) -> bool {
        true
    }
    fn uploads_confirmed(&self) -> ObjectStoreResult<bool> {
        Ok(self.uploaded.load(Ordering::SeqCst))
    }
    fn put(&self, name: &ObjectName, body: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.inner.put(name, body)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner.list(prefix, after, limit)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.inner.read_descriptor()
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.inner.create_descriptor(bytes)
    }
}

#[test]
fn a_global_only_provider_must_confirm_bytes_before_reporting_content_confirmed()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "test-only")?;
    vault.write_file(
        "pending",
        b"provider confirmation is not a successful local PUT",
    )?;
    std::fs::create_dir(root.path().join("store"))?;
    let store = GlobalConfirmationStore {
        inner: DirectoryObjectStore::open(root.path().join("store"), Default::default())?,
        uploaded: AtomicBool::new(false),
    };
    configure_test_store(&vault, &store.inner, false)?;
    let engine =
        VaultSyncEngine::new(&vault, &store).with_maintenance_options(StoreMaintenanceOptions {
            ..Default::default()
        });
    engine.synchronize()?;
    let packs = store
        .list("p/", None, 100)?
        .entries
        .into_iter()
        .filter_map(|entry| ObjectName::parse(&entry.name))
        .collect::<Vec<_>>();
    assert!(!packs.is_empty());
    let pending = engine.pack_confirmations(&packs)?;
    assert!(
        pending
            .iter()
            .all(|state| !state.content_confirmed && !state.fully_confirmed),
        "{pending:?}"
    );
    assert!(!vault.only_local_versions()?.is_empty());
    store.uploaded.store(true, Ordering::SeqCst);
    vault.flush_pending_records()?;
    engine.synchronize()?;
    assert!(
        engine
            .pack_confirmations(&packs)?
            .iter()
            .all(|state| state.content_confirmed && state.fully_confirmed)
    );
    assert!(vault.only_local_versions()?.is_empty());
    vault.close()?;
    Ok(())
}
