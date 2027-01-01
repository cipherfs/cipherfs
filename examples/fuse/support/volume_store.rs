//! Transparent store-call observation for isolated scale diagnostics.
//!
//! Counts logical ObjectStore calls, including unsuccessful requests. Provider
//! retries and wire bytes need their own transport measurements. Reset or read
//! final counts only after owned calls have completed. Names and payloads are
//! never retained by this observer, except for 64 bounded range identities used
//! to prove that the cold phase reads only authenticated overlapping units.

use cipherfs::sync::{
    Fetch, ObjectName, ObjectPage, ObjectStore, ObjectStoreLimits, ObjectStoreResult, PutResult,
    UploadState, UploadTarget,
};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Logical store requests during one isolated phase.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StoreCounters {
    /// Payload bytes returned by GETs, including accepted stream prefixes.
    pub get_returned_bytes: u64,
    /// LIST calls, including every continuation page.
    pub list_count: u64,
    /// All GET calls, including ranges, streams and descriptor reads.
    pub get_count: u64,
    /// All PUT calls, including owned parts/roots and descriptor creation.
    pub put_count: u64,
    /// DELETE calls.
    pub delete_count: u64,
    /// GET calls that request a range; already included in get_count.
    pub range_get_count: u64,
    /// GET calls that stream to a writer; already included in get_count.
    pub stream_get_count: u64,
    /// Descriptor GET calls; already included in get_count.
    pub descriptor_get_count: u64,
    /// Descriptor PUT calls; already included in put_count.
    pub descriptor_put_count: u64,
    /// Provider upload-state queries, separate from ordinary object requests.
    pub upload_state_query_count: u64,
}

impl StoreCounters {
    pub fn as_json(&self) -> serde_json::Value {
        serde_json::json!({"get_returned_bytes":self.get_returned_bytes,"list_count":self.list_count,"get_count":self.get_count,"put_count":self.put_count,"delete_count":self.delete_count,"range_get_count":self.range_get_count,"stream_get_count":self.stream_get_count,"descriptor_get_count":self.descriptor_get_count,"descriptor_put_count":self.descriptor_put_count,"upload_state_query_count":self.upload_state_query_count})
    }
}

#[derive(Default)]
struct Counts {
    received_bytes: AtomicU64,
    list: AtomicU64,
    get: AtomicU64,
    put: AtomicU64,
    delete: AtomicU64,
    range_get: AtomicU64,
    stream_get: AtomicU64,
    descriptor_get: AtomicU64,
    descriptor_put: AtomicU64,
    upload_state: AtomicU64,
}

/// Delegates every capability and operation to the original store unchanged.
pub struct MeasuredStore {
    inner: Arc<dyn ObjectStore>,
    counts: Arc<Counts>,
    ranges: Arc<std::sync::Mutex<Vec<(ObjectName, u64, u64)>>>,
}

impl MeasuredStore {
    /// Observe a store without changing its limits, owned-write rules or policy.
    pub fn new(inner: Arc<dyn ObjectStore>) -> Self {
        Self {
            inner,
            counts: Arc::new(Counts::default()),
            ranges: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// Reset a quiescent phase. Scoped transport clones share these counters.
    pub fn reset_counters(&self) {
        if let Ok(mut ranges) = self.ranges.lock() {
            ranges.clear();
        }
        for counter in [
            &self.counts.received_bytes,
            &self.counts.list,
            &self.counts.get,
            &self.counts.put,
            &self.counts.delete,
            &self.counts.range_get,
            &self.counts.stream_get,
            &self.counts.descriptor_get,
            &self.counts.descriptor_put,
            &self.counts.upload_state,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    pub fn ranges(&self) -> ObjectStoreResult<Vec<(ObjectName, u64, u64)>> {
        self.ranges
            .lock()
            .map(|ranges| ranges.clone())
            .map_err(|_| {
                cipherfs::sync::ObjectStoreError::Transport("isolated range observer lock poisoned")
            })
    }
    /// Read counters after the phase's owned calls have completed.
    pub fn counters(&self) -> StoreCounters {
        let read = |value: &AtomicU64| value.load(Ordering::Relaxed);
        StoreCounters {
            get_returned_bytes: read(&self.counts.received_bytes),
            list_count: read(&self.counts.list),
            get_count: read(&self.counts.get),
            put_count: read(&self.counts.put),
            delete_count: read(&self.counts.delete),
            range_get_count: read(&self.counts.range_get),
            stream_get_count: read(&self.counts.stream_get),
            descriptor_get_count: read(&self.counts.descriptor_get),
            descriptor_put_count: read(&self.counts.descriptor_put),
            upload_state_query_count: read(&self.counts.upload_state),
        }
    }
}

impl ObjectStore for MeasuredStore {
    fn volume_store_id(&self) -> Option<cipherfs::core::StoreId> {
        self.inner.volume_store_id()
    }
    fn online_volume_ids(&self) -> ObjectStoreResult<Option<Vec<cipherfs::core::StoreId>>> {
        self.inner.online_volume_ids()
    }
    fn volume_copies(&self) -> ObjectStoreResult<Option<u8>> {
        self.inner.volume_copies()
    }
    fn online_volume_paths(
        &self,
    ) -> ObjectStoreResult<Vec<(std::path::PathBuf, cipherfs::core::StoreId)>> {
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
        file: cipherfs::core::FileId,
        units: &[([u8; 32], u32)],
        cached: Option<&cipherfs::core::RemotePackPlacement>,
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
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
        placement: &cipherfs::core::RemotePackPlacement,
    ) -> ObjectStoreResult<bool> {
        self.inner.confirm_pack_placement(name, placement)
    }
    fn put_prepared_pack(
        &self,
        prepared: &cipherfs::core::PreparedRemotePack,
        placement: Option<&cipherfs::core::RemotePackPlacement>,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<PutResult> {
        self.counts.put.fetch_add(1, Ordering::Relaxed);
        self.inner.put_prepared_pack(prepared, placement, payload)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn requires_upload_confirmation(&self) -> bool {
        self.inner.requires_upload_confirmation()
    }
    fn upload_state(&self, target: UploadTarget<'_>) -> ObjectStoreResult<UploadState> {
        self.counts.upload_state.fetch_add(1, Ordering::Relaxed);
        self.inner.upload_state(target)
    }
    fn content_available(&self) -> bool {
        self.inner.content_available()
    }
    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
        self.inner.scoped_transport().map(|inner| {
            Arc::new(Self {
                inner,
                counts: self.counts.clone(),
                ranges: self.ranges.clone(),
            }) as Arc<dyn ObjectStore>
        })
    }
    fn cancel_pending(&self) {
        self.inner.cancel_pending();
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.counts.put.fetch_add(1, Ordering::Relaxed);
        self.inner.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.counts.get.fetch_add(1, Ordering::Relaxed);
        let fetched = self.inner.get(name)?;
        if let Fetch::Found(bytes) = &fetched {
            self.counts
                .received_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        Ok(fetched)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.counts.get.fetch_add(1, Ordering::Relaxed);
        self.counts.stream_get.fetch_add(1, Ordering::Relaxed);
        let mut measured = CountWriter {
            output,
            received_bytes: &self.counts.received_bytes,
        };
        self.inner.get_to_writer(name, &mut measured)
    }
    fn get_range(
        &self,
        name: &ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        self.counts.get.fetch_add(1, Ordering::Relaxed);
        self.counts.range_get.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut ranges) = self.ranges.lock() {
            if ranges.len() < 64 {
                ranges.push((*name, offset_bytes, length_bytes));
            }
        }
        let fetched = self.inner.get_range(name, offset_bytes, length_bytes)?;
        if let Fetch::Found(bytes) = &fetched {
            self.counts
                .received_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        Ok(fetched)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.counts.list.fetch_add(1, Ordering::Relaxed);
        self.inner.list(prefix, after, page_size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.counts.delete.fetch_add(1, Ordering::Relaxed);
        self.inner.delete(name)
    }
    /// Verified duplicate index containers carry no unique bytes; the "no
    /// deletes" acceptances count only deletions that remove stored content.
    fn delete_duplicate_index_container(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete_duplicate_index_container(name)
    }
    fn supports_range(&self) -> bool {
        self.inner.supports_range()
    }
    fn carries_content(&self) -> bool {
        self.inner.carries_content()
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.counts.get.fetch_add(1, Ordering::Relaxed);
        self.counts.descriptor_get.fetch_add(1, Ordering::Relaxed);
        let fetched = self.inner.read_descriptor()?;
        if let Some(bytes) = &fetched {
            self.counts
                .received_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        Ok(fetched)
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.counts.put.fetch_add(1, Ordering::Relaxed);
        self.counts.descriptor_put.fetch_add(1, Ordering::Relaxed);
        self.inner.create_descriptor(bytes)
    }
}

struct CountWriter<'a> {
    output: &'a mut (dyn Write + Send),
    received_bytes: &'a AtomicU64,
}
impl Write for CountWriter<'_> {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        let written = self.output.write(input)?;
        self.received_bytes
            .fetch_add(written as u64, Ordering::Relaxed);
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}
