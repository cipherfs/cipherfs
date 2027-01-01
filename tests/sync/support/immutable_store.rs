//! Test wrapper that forwards every `ObjectStore` method but offers no tail
//! appends, like a cloud store, and fixes the container target.
#![allow(dead_code)]

use cipherfs::core::index::DeviceId;
use cipherfs::core::{FileId, PreparedRemotePack, RemotePackPlacement, StoreId};
use cipherfs::sync::{
    Fetch, IndexAppendReport, IndexLayout, IndexTail, ObjectName, ObjectPage, ObjectStore,
    ObjectStoreError, ObjectStoreLimits, ObjectStoreResult, PutResult, UploadState, UploadTarget,
};
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct ImmutableStore {
    pub inner: Arc<dyn ObjectStore>,
    pub target_bytes: Option<u64>,
    pub append_calls: AtomicUsize,
    /// Deletions requested through this store.
    pub delete_calls: AtomicUsize,
    /// Refuse deletion, as S3 writer credentials do.
    pub deny_delete: bool,
}

impl ImmutableStore {
    /// Container layout without tail appends: only sealed containers are written.
    pub fn new(inner: impl ObjectStore + 'static, target_bytes: u64) -> Self {
        Self {
            inner: Arc::new(inner),
            target_bytes: Some(target_bytes),
            append_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            deny_delete: false,
        }
    }
}

impl ObjectStore for ImmutableStore {
    fn volume_store_id(&self) -> Option<StoreId> {
        self.inner.volume_store_id()
    }
    fn online_volume_ids(&self) -> ObjectStoreResult<Option<Vec<StoreId>>> {
        self.inner.online_volume_ids()
    }
    fn volume_copies(&self) -> ObjectStoreResult<Option<u8>> {
        self.inner.volume_copies()
    }
    fn online_volume_paths(&self) -> ObjectStoreResult<Vec<(std::path::PathBuf, StoreId)>> {
        self.inner.online_volume_paths()
    }
    fn reconcile_volume_metadata(&self) -> ObjectStoreResult<()> {
        self.inner.reconcile_volume_metadata()
    }
    fn refresh_volume_topology(&self) -> ObjectStoreResult<()> {
        self.inner.refresh_volume_topology()
    }
    fn prepare_file_placement(
        &self,
        file: FileId,
        units: &[([u8; 32], u32)],
        cached: Option<&RemotePackPlacement>,
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<RemotePackPlacement>> {
        self.inner
            .prepare_file_placement(file, units, cached, locators)
    }
    fn find_complete_version_placement(
        &self,
        units: &[([u8; 32], u32)],
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        self.inner.find_complete_version_placement(units, locators)
    }
    fn confirm_pack_placement(
        &self,
        name: &ObjectName,
        placement: &RemotePackPlacement,
    ) -> ObjectStoreResult<bool> {
        self.inner.confirm_pack_placement(name, placement)
    }
    fn put_prepared_pack(
        &self,
        prepared: &PreparedRemotePack,
        placement: Option<&cipherfs::core::RemotePackPlacement>,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<PutResult> {
        self.inner.put_prepared_pack(prepared, placement, payload)
    }
    fn object_created_at(
        &self,
        name: &ObjectName,
    ) -> ObjectStoreResult<Option<std::time::SystemTime>> {
        self.inner.object_created_at(name)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn requires_upload_confirmation(&self) -> bool {
        self.inner.requires_upload_confirmation()
    }
    fn upload_state(&self, target: UploadTarget<'_>) -> ObjectStoreResult<UploadState> {
        self.inner.upload_state(target)
    }
    fn recreate_object(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        self.inner.recreate_object(name)
    }
    fn uploads_confirmed(&self) -> ObjectStoreResult<bool> {
        self.inner.uploads_confirmed()
    }
    fn content_available(&self) -> bool {
        self.inner.content_available()
    }
    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    fn cancel_pending(&self) {
        self.inner.cancel_pending();
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.inner.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.inner.get(name)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.inner.get_to_writer(name, output)
    }
    fn get_range(&self, name: &ObjectName, offset: u64, length: u64) -> ObjectStoreResult<Fetch> {
        self.inner.get_range(name, offset, length)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner.list(prefix, after, page_size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        if self.deny_delete {
            return Err(ObjectStoreError::Unsupported("deletion is not permitted"));
        }
        self.inner.delete(name)
    }
    fn supports_range(&self) -> bool {
        self.inner.supports_range()
    }
    fn prefetch_content(&self, name: &ObjectName) {
        self.inner.prefetch_content(name);
    }
    fn carries_content(&self) -> bool {
        self.inner.carries_content()
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.inner.read_descriptor()
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.inner.create_descriptor(bytes)
    }
    fn index_layout(&self) -> IndexLayout {
        self.inner.index_layout()
    }
    fn index_container_target_bytes(&self) -> u64 {
        self.target_bytes
            .unwrap_or_else(|| self.inner.index_container_target_bytes())
    }
    fn index_appendable(&self) -> bool {
        false
    }
    fn append_index(
        &self,
        device: &DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        let _ = (device, through_seq, return_start, segment);
        self.append_calls.fetch_add(1, Ordering::SeqCst);
        Err(ObjectStoreError::Unsupported("index tail append"))
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<IndexTail>> {
        Ok(Vec::new())
    }
    fn read_index_tail(&self, _tail: &IndexTail) -> ObjectStoreResult<Fetch> {
        Ok(Fetch::NotArrived)
    }
}
