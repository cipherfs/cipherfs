//! Transparent store-call observation for isolated scale diagnostics.
//!
//! Counts logical ObjectStore calls and the bytes delivered by their payloads.
//! Provider retries and protocol overhead need separate transport measurements. Reset or read
//! final counts only after owned calls have completed. Names and payloads are
//! never retained by this observer.

use crate::sync::{
    Fetch, IndexAppendReport, IndexLayout, IndexTail, ObjectName, ObjectPage, ObjectStore,
    ObjectStoreLimits, ObjectStoreResult, PutResult, UploadState, UploadTarget,
};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Logical store requests during one isolated phase.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct StoreWorkCounters {
    /// LIST calls, including every continuation page.
    pub list_count: u64,
    /// All GET calls, including ranges, streams and descriptor reads.
    pub get_count: u64,
    /// Payload bytes delivered by object, range, stream, tail and descriptor reads.
    pub get_payload_length_bytes: u64,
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
    /// Whole-store provider confirmation scans; backend batch internals are
    /// intentionally distinct from individual upload-state API calls.
    pub upload_confirmation_scan_count: u64,
}

#[derive(Default)]
struct Reads {
    index: AtomicU64,
    pack: AtomicU64,
    checkpoint: AtomicU64,
    shard: AtomicU64,
    catalogue: AtomicU64,
    retained: AtomicU64,
    other: AtomicU64,
    list_index: AtomicU64,
    list_pack: AtomicU64,
    list_checkpoint: AtomicU64,
    list_other: AtomicU64,
    index_tail: AtomicU64,
}

impl Reads {
    fn counters(&self) -> [(&'static str, &AtomicU64); 12] {
        [
            ("index", &self.index),
            ("pack", &self.pack),
            ("checkpoint", &self.checkpoint),
            ("shard", &self.shard),
            ("catalogue", &self.catalogue),
            ("retained", &self.retained),
            ("other", &self.other),
            ("list_index", &self.list_index),
            ("list_pack", &self.list_pack),
            ("list_checkpoint", &self.list_checkpoint),
            ("list_other", &self.list_other),
            ("index_tail", &self.index_tail),
        ]
    }
}

#[derive(Default)]
struct Counts {
    reads: Reads,
    list: AtomicU64,
    get: AtomicU64,
    get_payload_bytes: AtomicU64,
    put: AtomicU64,
    delete: AtomicU64,
    range_get: AtomicU64,
    stream_get: AtomicU64,
    descriptor_get: AtomicU64,
    descriptor_put: AtomicU64,
    upload_state: AtomicU64,
    upload_confirmation: AtomicU64,
}

/// Delegates every capability and operation to the original store unchanged.
pub struct StoreObserver<const DEFAULT_LATENCY_MS: u64> {
    inner: Arc<dyn ObjectStore>,
    counts: Arc<Counts>,
    latency: std::time::Duration,
}

impl<const DEFAULT_LATENCY_MS: u64> StoreObserver<DEFAULT_LATENCY_MS> {
    /// Observe a store without changing its limits, owned-write rules or policy.
    pub fn new(inner: Arc<dyn ObjectStore>) -> Self {
        Self {
            inner,
            counts: Arc::new(Counts::default()),
            latency: std::time::Duration::from_millis(DEFAULT_LATENCY_MS),
        }
    }

    /// Add a fixed delay to every logical PUT, GET and LIST request.
    pub fn with_latency(inner: Arc<dyn ObjectStore>, latency: std::time::Duration) -> Self {
        Self {
            latency,
            ..Self::new(inner)
        }
    }

    fn delay(&self) {
        if !self.latency.is_zero() {
            std::thread::sleep(self.latency);
        }
    }

    fn observe_fetch(&self, fetch: ObjectStoreResult<Fetch>) -> ObjectStoreResult<Fetch> {
        if let Ok(Fetch::Found(bytes)) = &fetch {
            self.counts
                .get_payload_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        fetch
    }

    /// Reset a quiescent phase. Scoped transport clones share these counters.
    pub fn reset_counters(&self) {
        for (_, counter) in self.counts.reads.counters() {
            counter.store(0, Ordering::Relaxed);
        }
        for counter in [
            &self.counts.list,
            &self.counts.get,
            &self.counts.get_payload_bytes,
            &self.counts.put,
            &self.counts.delete,
            &self.counts.range_get,
            &self.counts.stream_get,
            &self.counts.descriptor_get,
            &self.counts.descriptor_put,
            &self.counts.upload_state,
            &self.counts.upload_confirmation,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    /// Logical whole-object GET and LIST attempts by category, plus tail reads.
    /// Range, streamed and descriptor reads remain separate in `counters`.
    /// A checkpoint data miss has no header and is counted under other.
    pub fn read_classes(&self) -> std::collections::BTreeMap<&'static str, u64> {
        self.counts
            .reads
            .counters()
            .into_iter()
            .map(|(name, v)| (name, v.load(Ordering::Relaxed)))
            .collect()
    }

    /// Read counters after the phase's owned calls have completed.
    pub fn counters(&self) -> StoreWorkCounters {
        let read = |value: &AtomicU64| value.load(Ordering::Relaxed);
        StoreWorkCounters {
            list_count: read(&self.counts.list),
            get_count: read(&self.counts.get),
            get_payload_length_bytes: read(&self.counts.get_payload_bytes),
            put_count: read(&self.counts.put),
            delete_count: read(&self.counts.delete),
            range_get_count: read(&self.counts.range_get),
            stream_get_count: read(&self.counts.stream_get),
            descriptor_get_count: read(&self.counts.descriptor_get),
            descriptor_put_count: read(&self.counts.descriptor_put),
            upload_state_query_count: read(&self.counts.upload_state),
            upload_confirmation_scan_count: read(&self.counts.upload_confirmation),
        }
    }
}

impl<const DEFAULT_LATENCY_MS: u64> ObjectStore for StoreObserver<DEFAULT_LATENCY_MS> {
    fn layout(&self) -> ObjectStoreResult<cipherfs::core::index::store_layout::StoreLayout> {
        self.inner.layout()
    }
    fn object_created_at(
        &self,
        name: &ObjectName,
    ) -> ObjectStoreResult<Option<std::time::SystemTime>> {
        self.inner.object_created_at(name)
    }
    fn confirms_absent(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        self.inner.confirms_absent(name)
    }
    fn index_layout(&self) -> IndexLayout {
        self.inner.index_layout()
    }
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
    ) -> ObjectStoreResult<IndexAppendReport> {
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn append_index_after_checkpoint(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        compacted_through: u64,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        self.inner.append_index_after_checkpoint(
            device,
            through_seq,
            return_start,
            compacted_through,
            segment,
        )
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<IndexTail>> {
        self.inner.list_index_tails()
    }
    fn read_index_tail(&self, tail: &IndexTail) -> ObjectStoreResult<Fetch> {
        self.counts.reads.index_tail.fetch_add(1, Ordering::Relaxed);
        self.observe_fetch(self.inner.read_index_tail(tail))
    }
    fn prefetch_content(&self, name: &ObjectName) {
        self.inner.prefetch_content(name);
    }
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
        self.delay();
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
    fn recreate_object(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        self.delay();
        self.counts.put.fetch_add(1, Ordering::Relaxed);
        self.inner.recreate_object(name)
    }
    fn uploads_confirmed(&self) -> ObjectStoreResult<bool> {
        self.counts
            .upload_confirmation
            .fetch_add(1, Ordering::Relaxed);
        self.inner.uploads_confirmed()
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
                latency: self.latency,
            }) as Arc<dyn ObjectStore>
        })
    }
    fn cancel_pending(&self) {
        self.inner.cancel_pending();
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.delay();
        self.counts.put.fetch_add(1, Ordering::Relaxed);
        let result = self.inner.put(name, payload);
        let action = match &result {
            Ok(PutResult::Created) => "created",
            Ok(PutResult::AlreadyPresent) => "exists",
            _ => "incomplete",
        };
        crate::core::work_metrics::checkpoint::record(*name, action, "-", 0, 0);
        result
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.delay();
        self.counts.get.fetch_add(1, Ordering::Relaxed);
        let result = self.inner.get(name);
        let action = if matches!(&result, Ok(Fetch::Found(_))) {
            "get"
        } else {
            "miss"
        };
        crate::core::work_metrics::checkpoint::record(*name, action, "-", 0, 0);
        let reads = &self.counts.reads;
        let class = match name {
            ObjectName::Segment { .. } | ObjectName::SegmentContainer { .. } => &reads.index,
            ObjectName::Pack { .. } => &reads.pack,
            ObjectName::Checkpoint { .. } => &reads.checkpoint,
            ObjectName::CheckpointData { .. } => match &result {
                Ok(Fetch::Found(bytes)) => {
                    match crate::core::format::page_frame::peek_header(bytes) {
                        Ok(header) => match header.kind {
                            crate::core::format::page_frame::PageKind::Shard => &reads.shard,
                            crate::core::format::page_frame::PageKind::Catalogue => {
                                &reads.catalogue
                            }
                            crate::core::format::page_frame::PageKind::PageListBranch
                            | crate::core::format::page_frame::PageKind::CompactedData
                            | crate::core::format::page_frame::PageKind::HeadBitmap
                            | crate::core::format::page_frame::PageKind::RetiredBitmap
                            | crate::core::format::page_frame::PageKind::ReleasedBitmap => {
                                &reads.retained
                            }
                            _ => &reads.other,
                        },
                        Err(_) => &reads.other,
                    }
                }
                _ => &reads.other,
            },
            _ => &reads.other,
        };
        class.fetch_add(1, Ordering::Relaxed);
        self.observe_fetch(result)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.delay();
        self.counts.get.fetch_add(1, Ordering::Relaxed);
        self.counts.stream_get.fetch_add(1, Ordering::Relaxed);
        let mut counted = CountedWriter {
            output,
            bytes: &self.counts.get_payload_bytes,
        };
        self.inner.get_to_writer(name, &mut counted)
    }
    fn get_range(
        &self,
        name: &ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        self.delay();
        self.counts.get.fetch_add(1, Ordering::Relaxed);
        self.counts.range_get.fetch_add(1, Ordering::Relaxed);
        self.observe_fetch(self.inner.get_range(name, offset_bytes, length_bytes))
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.delay();
        self.counts.list.fetch_add(1, Ordering::Relaxed);
        let reads = &self.counts.reads;
        let class = match prefix.split_once('/') {
            Some(("i", _)) => &reads.list_index,
            Some(("p", _)) => &reads.list_pack,
            Some(("c" | "k", _)) => &reads.list_checkpoint,
            _ => &reads.list_other,
        };
        class.fetch_add(1, Ordering::Relaxed);
        self.inner.list(prefix, after, page_size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.counts.delete.fetch_add(1, Ordering::Relaxed);
        self.inner.delete(name)
    }
    fn delete_duplicate_index_container(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.counts.delete.fetch_add(1, Ordering::Relaxed);
        self.inner.delete_duplicate_index_container(name)
    }
    fn supports_range(&self) -> bool {
        self.inner.supports_range()
    }
    fn carries_content(&self) -> bool {
        self.inner.carries_content()
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.delay();
        self.counts.get.fetch_add(1, Ordering::Relaxed);
        self.counts.descriptor_get.fetch_add(1, Ordering::Relaxed);
        let descriptor = self.inner.read_descriptor()?;
        if let Some(bytes) = &descriptor {
            self.counts
                .get_payload_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        Ok(descriptor)
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.delay();
        self.counts.put.fetch_add(1, Ordering::Relaxed);
        self.counts.descriptor_put.fetch_add(1, Ordering::Relaxed);
        self.inner.create_descriptor(bytes)
    }
}

/// Capability-preserving latency simulator with logical request counters.
/// Construct with `with_latency`; 200 ms is the scale regression baseline.
pub type LatencyObjectStore = StoreObserver<200>;

/// Observe requests without adding transport delay.
pub type ObservedStore = StoreObserver<0>;

struct CountedWriter<'a> {
    output: &'a mut (dyn Write + Send),
    bytes: &'a AtomicU64,
}

impl Write for CountedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let count = self.output.write(bytes)?;
        self.bytes.fetch_add(count as u64, Ordering::Relaxed);
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}
