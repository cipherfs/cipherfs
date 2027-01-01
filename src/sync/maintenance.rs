//! Local runtime capabilities; none changes the signed format or grants authority.
use crate::sync::{
    Fetch, IndexAppendReport, IndexLayout, IndexTail, ObjectName, ObjectPage, ObjectStore,
    ObjectStoreError, ObjectStoreLimits, ObjectStoreResult, PutResult, UploadState, UploadTarget,
};
use std::{
    io::{Read, Write},
    sync::Arc,
};

/// Production defaults. Checkpoints are on; experimental mechanisms require explicit opt-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StoreMaintenanceOptions {
    /// Publish native checkpoints automatically and permit attestation.
    pub checkpoint_publication_enabled: bool,
    /// New log segments since the previous checkpoint before another is published.
    pub checkpoint_min_new_segments_count: u64,
    /// Least time between two automatic checkpoint publications.
    pub checkpoint_min_interval_ms: u64,
    /// Use the one-hour anchor proposal interval for application retention.
    pub finality_application_profile_enabled: bool,
    /// Span used to partition checkpoint inputs by their original timestamp.
    pub checkpoint_generation_span_ms: u64,
    /// Keep superseded checkpoint objects for this many milliseconds.
    pub checkpoint_prune_grace_ms: u64,
    /// For unconfigured stores in tests, schedule the anchored-plan collector.
    /// Configured stores use the device-local reclaimer setting for each round.
    pub garbage_collection_enabled: bool,
    /// Publish locally spooled audit objects under a/.
    pub audit_publication_enabled: bool,
    /// Start a new device from the newest native checkpoint instead of replaying all logs.
    pub checkpoint_bootstrap_enabled: bool,
    /// Run the existing recovery-notice activation scheduler.
    pub recovery_notice_management_enabled: bool,
}

impl Default for StoreMaintenanceOptions {
    fn default() -> Self {
        Self {
            checkpoint_publication_enabled: true,
            checkpoint_min_new_segments_count: 4096,
            checkpoint_min_interval_ms: 6 * 60 * 60 * 1000,
            finality_application_profile_enabled: false,
            checkpoint_generation_span_ms: u64::MAX,
            checkpoint_prune_grace_ms: 7 * 24 * 60 * 60 * 1000,
            garbage_collection_enabled: false,
            audit_publication_enabled: false,
            checkpoint_bootstrap_enabled: true,
            recovery_notice_management_enabled: false,
        }
    }
}

impl StoreMaintenanceOptions {
    /// Reject unavailable mechanisms before any transport operation.
    pub fn validate(self) -> ObjectStoreResult<()> {
        if self.checkpoint_generation_span_ms == 0 {
            return Err(ObjectStoreError::InvalidConfiguration(
                "checkpoint generation span must be positive",
            ));
        }
        Ok(())
    }

    fn check_write(self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.validate()?;
        let allowed = match name {
            ObjectName::FormatNotice { .. } => false,
            ObjectName::Store(_)
            | ObjectName::Segment { .. }
            | ObjectName::SegmentContainer { .. }
            | ObjectName::Pack { .. }
            | ObjectName::Recovery { .. } => true,
            ObjectName::Checkpoint { .. } | ObjectName::CheckpointData { .. } => {
                self.checkpoint_publication_enabled
            }
            ObjectName::AuditSegment { .. } => self.audit_publication_enabled,
        };
        if allowed {
            Ok(())
        } else {
            Err(ObjectStoreError::Unsupported(
                "object publication is disabled by the production profile",
            ))
        }
    }
}

enum Transport<'a> {
    Borrowed(&'a dyn ObjectStore),
    Scoped(Arc<dyn ObjectStore>),
}

/// Fence every writer path, including scoped publication-owned transports.
pub(in crate::sync) struct ProfiledStore<'a> {
    inner: Transport<'a>,
    pub(in crate::sync) options: StoreMaintenanceOptions,
}
impl<'a> ProfiledStore<'a> {
    pub(in crate::sync) fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner: Transport::Borrowed(inner),
            options: StoreMaintenanceOptions::default(),
        }
    }
    pub(in crate::sync) fn inner(&self) -> &dyn ObjectStore {
        match &self.inner {
            Transport::Borrowed(inner) => *inner,
            Transport::Scoped(inner) => inner.as_ref(),
        }
    }
}
impl ObjectStore for ProfiledStore<'_> {
    fn reclaimer_transport(
        &self,
        reference: &cipherfs::core::storage::CredentialReference,
    ) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
        self.inner().reclaimer_transport(reference)
    }
    fn layout(&self) -> ObjectStoreResult<cipherfs::core::index::store_layout::StoreLayout> {
        self.inner().layout()
    }
    fn object_created_at(
        &self,
        name: &crate::sync::ObjectName,
    ) -> ObjectStoreResult<Option<std::time::SystemTime>> {
        self.inner().object_created_at(name)
    }
    fn confirms_absent(&self, name: &crate::sync::ObjectName) -> ObjectStoreResult<bool> {
        self.inner().confirms_absent(name)
    }

    fn prefetch_content(&self, name: &ObjectName) {
        self.inner().prefetch_content(name);
    }
    fn volume_store_id(&self) -> Option<cipherfs::core::StoreId> {
        self.inner().volume_store_id()
    }
    fn online_volume_ids(&self) -> ObjectStoreResult<Option<Vec<cipherfs::core::StoreId>>> {
        self.inner().online_volume_ids()
    }
    fn volume_copies(&self) -> ObjectStoreResult<Option<u8>> {
        self.inner().volume_copies()
    }
    fn online_volume_paths(
        &self,
    ) -> ObjectStoreResult<Vec<(std::path::PathBuf, cipherfs::core::StoreId)>> {
        self.inner().online_volume_paths()
    }
    fn reconcile_volume_metadata(&self) -> ObjectStoreResult<()> {
        self.inner().reconcile_volume_metadata()
    }
    fn refresh_volume_topology(&self) -> ObjectStoreResult<()> {
        self.inner().refresh_volume_topology()
    }
    fn prepare_file_placement(
        &self,
        file: cipherfs::core::FileId,
        units: &[([u8; 32], u32)],
        cached: Option<&cipherfs::core::RemotePackPlacement>,
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        self.inner()
            .prepare_file_placement(file, units, cached, locators)
    }
    fn find_complete_version_placement(
        &self,
        units: &[([u8; 32], u32)],
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        self.inner()
            .find_complete_version_placement(units, locators)
    }
    fn confirm_pack_placement(
        &self,
        name: &ObjectName,
        placement: &cipherfs::core::RemotePackPlacement,
    ) -> ObjectStoreResult<bool> {
        self.inner().confirm_pack_placement(name, placement)
    }
    fn put_prepared_pack(
        &self,
        prepared: &cipherfs::core::PreparedRemotePack,
        placement: Option<&cipherfs::core::RemotePackPlacement>,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<PutResult> {
        self.options.check_write(&prepared.locator.pack)?;
        self.inner().put_prepared_pack(prepared, placement, payload)
    }

    fn index_layout(&self) -> IndexLayout {
        self.inner().index_layout()
    }
    fn index_container_target_bytes(&self) -> u64 {
        self.inner().index_container_target_bytes()
    }
    fn index_appendable(&self) -> bool {
        self.inner().index_appendable()
    }
    fn append_index(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        self.append_index_after_checkpoint(device, through_seq, return_start, 0, segment)
    }
    fn append_index_after_checkpoint(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        compacted_through: u64,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<IndexAppendReport> {
        self.options.check_write(&ObjectName::SegmentContainer {
            device: *device,
            first: 1,
            last: 1,
            hash: [0; 32],
            len: 1,
        })?;
        self.inner().append_index_after_checkpoint(
            device,
            through_seq,
            return_start,
            compacted_through,
            segment,
        )
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<IndexTail>> {
        self.inner().list_index_tails()
    }
    fn read_index_tail(&self, tail: &IndexTail) -> ObjectStoreResult<Fetch> {
        self.inner().read_index_tail(tail)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner().limits()
    }
    fn requires_upload_confirmation(&self) -> bool {
        self.inner().requires_upload_confirmation()
    }
    fn upload_state(&self, target: UploadTarget<'_>) -> ObjectStoreResult<UploadState> {
        self.inner().upload_state(target)
    }
    fn recreate_object(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        self.options.check_write(name)?;
        self.inner().recreate_object(name)
    }
    fn uploads_confirmed(&self) -> ObjectStoreResult<bool> {
        self.inner().uploads_confirmed()
    }
    fn content_available(&self) -> bool {
        self.inner().content_available()
    }
    fn is_closed(&self) -> bool {
        self.inner().is_closed()
    }
    fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
        self.inner().scoped_transport().map(|inner| {
            Arc::new(ProfiledStore {
                inner: Transport::Scoped(inner),
                options: self.options,
            }) as Arc<dyn ObjectStore>
        })
    }
    fn cancel_pending(&self) {
        self.inner().cancel_pending();
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.options.check_write(name)?;
        self.inner().put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.inner().get(name)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.inner().get_to_writer(name, output)
    }
    fn get_range(&self, name: &ObjectName, offset: u64, length: u64) -> ObjectStoreResult<Fetch> {
        self.inner().get_range(name, offset, length)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner().list(prefix, after, size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        if matches!(name, ObjectName::FormatNotice { .. }) {
            return self.options.check_write(name);
        }
        self.options.validate()?;
        if matches!(
            name,
            ObjectName::Checkpoint { .. } | ObjectName::CheckpointData { .. }
        ) {
            return self.inner().delete(name);
        }
        if !self.options.garbage_collection_enabled {
            return Err(ObjectStoreError::Unsupported(
                "garbage collection is disabled by the production profile",
            ));
        }
        self.inner().delete(name)
    }
    fn delete_duplicate_index_container(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        // Not garbage collection: the merged container holds the same signed
        // segments, so the production fence passes it on to the store.
        if !matches!(name, ObjectName::SegmentContainer { .. }) {
            return Err(ObjectStoreError::Unsupported(
                "only index containers are deleted as duplicates",
            ));
        }
        self.inner().delete_duplicate_index_container(name)
    }
    fn supports_range(&self) -> bool {
        self.inner().supports_range()
    }
    fn carries_content(&self) -> bool {
        self.inner().carries_content()
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.inner().read_descriptor()
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.options.validate()?;
        self.inner().create_descriptor(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipherfs::core::index::{DeviceId, StoreId};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Spy(Arc<AtomicUsize>);
    impl ObjectStore for Spy {
        fn limits(&self) -> ObjectStoreLimits {
            ObjectStoreLimits::default()
        }
        fn put(&self, _: &ObjectName, _: &mut dyn Read) -> ObjectStoreResult<PutResult> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(PutResult::Created)
        }
        fn get(&self, _: &ObjectName) -> ObjectStoreResult<Fetch> {
            Ok(Fetch::NotArrived)
        }
        fn list(&self, _: &str, _: Option<&str>, _: usize) -> ObjectStoreResult<ObjectPage> {
            Ok(ObjectPage {
                entries: Vec::new(),
                next_after: None,
            })
        }
        fn delete(&self, _: &ObjectName) -> ObjectStoreResult<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
            Some(Arc::new(Spy(self.0.clone())))
        }
    }

    #[test]
    fn every_extension_and_delete_is_fenced_in_borrowed_and_scoped_transports()
    -> Result<(), Box<dyn std::error::Error>> {
        let calls = Arc::new(AtomicUsize::new(0));
        let spy = Spy(calls.clone());
        let mut guarded = ProfiledStore::new(&spy);
        // Checkpoint publication is on by default; this test fences the extensions that are off.
        guarded.options.checkpoint_publication_enabled = false;
        let scoped = guarded.scoped_transport().ok_or("scoped spy missing")?;
        let device = DeviceId([1; 32]);
        let forbidden = [
            ObjectName::Checkpoint {
                publisher: device,
                publication_seq: 1,
                hash: [2; 32],
                len: 1,
            },
            ObjectName::CheckpointData {
                hash: [2; 32],
                len: 1,
            },
            ObjectName::AuditSegment {
                device,
                seq: 1,
                hash: [2; 32],
                len: 1,
            },
        ];
        for store in [&guarded as &dyn ObjectStore, scoped.as_ref()] {
            for name in forbidden {
                assert!(store.put(&name, &mut b"x".as_slice()).is_err());
                match &name {
                    ObjectName::Checkpoint { .. } | ObjectName::CheckpointData { .. } => {
                        assert!(store.delete(&name).is_ok());
                    }
                    _ => assert!(store.delete(&name).is_err()),
                }
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        for name in [
            ObjectName::Store(StoreId([2; 16])),
            ObjectName::Segment {
                device,
                seq: 1,
                hash: [2; 32],
                len: 1,
            },
            ObjectName::Pack {
                owner: device,
                slot: 1,
                hash: [2; 32],
                len: 1,
            },
            ObjectName::Recovery {
                hash: [2; 32],
                len: 1,
            },
        ] {
            guarded.put(&name, &mut b"x".as_slice())?;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 8);
        Ok(())
    }

    #[test]
    fn enabling_one_extension_does_not_enable_the_others_or_deletion()
    -> Result<(), Box<dyn std::error::Error>> {
        let calls = Arc::new(AtomicUsize::new(0));
        let spy = Spy(calls.clone());
        let mut guarded = ProfiledStore::new(&spy);
        guarded.options.checkpoint_publication_enabled = false;
        guarded.options.audit_publication_enabled = true;
        let audit = ObjectName::AuditSegment {
            device: DeviceId([1; 32]),
            seq: 1,
            hash: [2; 32],
            len: 1,
        };
        guarded.put(&audit, &mut b"x".as_slice())?;
        assert!(guarded.delete(&audit).is_err());
        assert!(
            guarded
                .put(
                    &ObjectName::CheckpointData {
                        hash: [2; 32],
                        len: 1
                    },
                    &mut b"x".as_slice()
                )
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        Ok(())
    }
}
