//! Long-lived directory transports follow conversion, encrypted local volume
//! configuration and newer public topology without retaining vault ownership.
use super::*;
use cipherfs::core::index::VaultId;
use cipherfs::core::vault::VolumeStoreConfigSource;
use cipherfs::core::{FileId, PreparedRemotePack, RemotePackPlacement};
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};

struct Cached {
    location: StoreLocation,
    store: Arc<dyn ObjectStore>,
    topology: Option<VolumeDescriptor>,
}
struct ScopedStore {
    root: Arc<dyn ObjectStore>,
    store: Arc<dyn ObjectStore>,
    owned: bool,
}
#[derive(Default)]
struct ScopedCache {
    current: Option<ScopedStore>,
    retired: Vec<Weak<dyn ObjectStore>>,
}
pub(crate) struct LiveVolumeStore {
    id: StoreId,
    vault_id: VaultId,
    source: VolumeStoreConfigSource,
    cached: Arc<Mutex<Option<Cached>>>,
    scoped: Mutex<ScopedCache>,
    cancelled: AtomicBool,
}
fn no_online(error: &ObjectStoreError) -> bool {
    matches!(
        error,
        ObjectStoreError::InvalidConfiguration("No online volumes")
    )
}
fn same_topology(a: &Option<VolumeDescriptor>, b: &Option<VolumeDescriptor>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.store_id == b.store_id
                && a.vault_id == b.vault_id
                && a.volumes == b.volumes
                && a.copies == b.copies
                && a.written_at_epoch_ms == b.written_at_epoch_ms
        }
        _ => false,
    }
}
impl LiveVolumeStore {
    pub(crate) fn new(
        id: StoreId,
        vault_id: VaultId,
        source: VolumeStoreConfigSource,
    ) -> ObjectStoreResult<Self> {
        let store = Self {
            id,
            vault_id,
            source,
            cached: Arc::new(Mutex::new(None)),
            scoped: Mutex::default(),
            cancelled: AtomicBool::new(false),
        };
        if let Err(error) = store.resolve(true) {
            if !no_online(&error) {
                return Err(error);
            }
        }
        Ok(store)
    }
    fn resolve(&self, force: bool) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(ObjectStoreError::Transport(
                "Local directory transport cancelled",
            ));
        }
        let configured = self.source.location(self.id).map_err(|_| {
            ObjectStoreError::Transport("Local directory configuration unavailable")
        })?;
        // Removing a background configuration does not revoke an already-open
        // explicit transport. Closing its owner still fails the source check
        // above, including after another owner reopens the same vault.
        let location = match configured {
            Some(location) => location,
            None => self
                .cached
                .lock()
                .map_err(|_| {
                    ObjectStoreError::Transport("Local directory transport cache poisoned")
                })?
                .as_ref()
                .map(|cached| cached.location.clone())
                .ok_or(ObjectStoreError::InvalidConfiguration(
                    "Local directory store is no longer configured",
                ))?,
        };
        if !force {
            let cached = self.cached.lock().map_err(|_| {
                ObjectStoreError::Transport("Local directory transport cache poisoned")
            })?;
            if let Some(cached) = cached.as_ref().filter(|cached| cached.location == location) {
                return self.scope(cached.store.clone());
            }
        }
        let (next, topology): (Arc<dyn ObjectStore>, Option<VolumeDescriptor>) = match &location {
            StoreLocation::Directory { path, cloud_folder } => (
                Arc::new(
                    DirectoryObjectStore::open(path, ObjectStoreLimits::default())?
                        .with_cloud_folder(*cloud_folder),
                ),
                None,
            ),
            StoreLocation::Volumes { .. } => {
                let group = VolumeGroupStore::open(&location)?;
                if group.descriptor.store_id != self.id
                    || group.descriptor.vault_id != self.vault_id
                {
                    return Err(ObjectStoreError::InvalidConfiguration(
                        "Configured volume identity mismatch",
                    ));
                }
                let descriptor = group.descriptor.clone();
                (Arc::new(group), Some(descriptor))
            }
            _ => {
                return Err(ObjectStoreError::InvalidConfiguration(
                    "Not a local directory transport",
                ));
            }
        };
        let mut cached = self
            .cached
            .lock()
            .map_err(|_| ObjectStoreError::Transport("Local directory transport cache poisoned"))?;
        if let Some(current) = cached.as_ref().filter(|cached| {
            cached.location == location && same_topology(&cached.topology, &topology)
        }) {
            return self.scope(current.store.clone());
        }
        *cached = Some(Cached {
            location,
            store: next.clone(),
            topology,
        });
        self.scope(next)
    }
    fn scope(&self, root: Arc<dyn ObjectStore>) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
        let mut scopes = self
            .scoped
            .lock()
            .map_err(|_| ObjectStoreError::Transport("Local directory scope cache poisoned"))?;
        if self.cancelled.load(Ordering::Acquire) {
            return Err(ObjectStoreError::Transport(
                "Local directory transport cancelled",
            ));
        }
        if let Some(current) = scopes
            .current
            .as_ref()
            .filter(|s| Arc::ptr_eq(&s.root, &root))
        {
            return Ok(current.store.clone());
        }
        // Retain only weak references to old scopes; an in-flight operation
        // keeps its transport alive and must still receive owner cancellation.
        scopes.retired.retain(|scope| scope.strong_count() != 0);
        if let Some(old) = scopes.current.take().filter(|old| old.owned) {
            scopes.retired.push(Arc::downgrade(&old.store));
        }
        let scoped = root.scoped_transport();
        let owned = scoped.is_some();
        let store = scoped.unwrap_or_else(|| root.clone());
        scopes.current = Some(ScopedStore {
            root,
            store: store.clone(),
            owned,
        });
        Ok(store)
    }
    fn read<T>(
        &self,
        mut call: impl FnMut(&dyn ObjectStore) -> ObjectStoreResult<T>,
    ) -> ObjectStoreResult<T> {
        match call(self.resolve(false)?.as_ref()) {
            Err(ObjectStoreError::InvalidConfiguration(
                "Volume topology changed; reopen the store",
            )) => call(self.resolve(true)?.as_ref()),
            result => result,
        }
    }
}
impl ObjectStore for LiveVolumeStore {
    fn prefetch_content(&self, name: &ObjectName) {
        if self.is_closed() {
            return;
        }
        // Optional lookahead never opens a store or reads local configuration.
        // A foreground operation will initialize the scope if needed.
        let store = self
            .scoped
            .try_lock()
            .ok()
            .and_then(|scopes| scopes.current.as_ref().map(|scope| scope.store.clone()));
        if let Some(store) = store {
            store.prefetch_content(name);
        }
    }
    fn limits(&self) -> ObjectStoreLimits {
        ObjectStoreLimits::default()
    }
    fn volume_store_id(&self) -> Option<StoreId> {
        self.source
            .location(self.id)
            .ok()
            .flatten()
            .filter(|location| matches!(location, StoreLocation::Volumes { .. }))
            .map(|_| self.id)
    }
    fn online_volume_ids(&self) -> ObjectStoreResult<Option<Vec<StoreId>>> {
        if self.volume_store_id().is_none() {
            return Ok(None);
        }
        self.resolve(true)?.online_volume_ids()
    }
    fn volume_copies(&self) -> ObjectStoreResult<Option<u8>> {
        if self.volume_store_id().is_none() {
            return Ok(None);
        }
        self.resolve(true)?.volume_copies()
    }
    fn online_volume_paths(&self) -> ObjectStoreResult<Vec<(std::path::PathBuf, StoreId)>> {
        self.read(|group| group.online_volume_paths())
    }
    fn reconcile_volume_metadata(&self) -> ObjectStoreResult<()> {
        self.resolve(true)?.reconcile_volume_metadata()
    }
    fn refresh_volume_topology(&self) -> ObjectStoreResult<()> {
        self.resolve(true)?.refresh_volume_topology()
    }
    fn prepare_file_placement(
        &self,
        file: FileId,
        units: &[([u8; 32], u32)],
        cached: Option<&RemotePackPlacement>,
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<RemotePackPlacement>> {
        self.read(|group| group.prepare_file_placement(file, units, cached, locators))
    }
    fn find_complete_version_placement(
        &self,
        units: &[([u8; 32], u32)],
        locators: &cipherfs::core::vault::PackLocatorIndex,
    ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
        self.read(|group| group.find_complete_version_placement(units, locators))
    }
    fn confirm_pack_placement(
        &self,
        name: &ObjectName,
        placement: &RemotePackPlacement,
    ) -> ObjectStoreResult<bool> {
        self.read(|group| group.confirm_pack_placement(name, placement))
    }
    fn put_prepared_pack(
        &self,
        prepared: &PreparedRemotePack,
        placement: Option<&cipherfs::core::RemotePackPlacement>,
        payload: &mut dyn Read,
    ) -> ObjectStoreResult<PutResult> {
        self.resolve(false)?
            .put_prepared_pack(prepared, placement, payload)
    }
    fn requires_upload_confirmation(&self) -> bool {
        self.resolve(false)
            .map_or(true, |store| store.requires_upload_confirmation())
    }
    fn upload_state(
        &self,
        target: crate::sync::object_store::UploadTarget<'_>,
    ) -> ObjectStoreResult<crate::sync::object_store::UploadState> {
        self.read(|store| store.upload_state(target))
    }
    fn recreate_object(&self, name: &crate::sync::ObjectName) -> ObjectStoreResult<bool> {
        self.resolve(false)?.recreate_object(name)
    }
    fn uploads_confirmed(&self) -> ObjectStoreResult<bool> {
        self.read(|store| store.uploads_confirmed())
    }
    fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
        Some(Arc::new(Self {
            id: self.id,
            vault_id: self.vault_id,
            source: self.source.clone(),
            cached: self.cached.clone(),
            scoped: Mutex::default(),
            cancelled: AtomicBool::new(false),
        }))
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.resolve(false)?.put(name, payload)
    }
    fn index_layout(&self) -> crate::sync::object_store::IndexLayout {
        self.resolve(false).map_or(
            crate::sync::object_store::IndexLayout::Containers,
            |store| store.index_layout(),
        )
    }
    fn index_container_target_bytes(&self) -> u64 {
        self.resolve(false).map_or(
            crate::sync::object_store::DEFAULT_INDEX_CONTAINER_TARGET_BYTES,
            |store| store.index_container_target_bytes(),
        )
    }
    fn index_appendable(&self) -> bool {
        self.resolve(false)
            .is_ok_and(|store| store.index_appendable())
    }
    fn append_index(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<crate::sync::object_store::IndexAppendReport> {
        self.resolve(false)?
            .append_index(device, through_seq, return_start, segment)
    }
    fn append_index_after_checkpoint(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        compacted_through: u64,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<crate::sync::object_store::IndexAppendReport> {
        self.resolve(false)?.append_index_after_checkpoint(
            device,
            through_seq,
            return_start,
            compacted_through,
            segment,
        )
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<crate::sync::object_store::IndexTail>> {
        self.read(|group| group.list_index_tails())
    }
    fn read_index_tail(
        &self,
        tail: &crate::sync::object_store::IndexTail,
    ) -> ObjectStoreResult<Fetch> {
        self.read(|group| group.read_index_tail(tail))
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.read(|group| group.get(name))
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.read(|group| group.get_to_writer(name, output))
    }
    fn get_range(&self, name: &ObjectName, offset: u64, length: u64) -> ObjectStoreResult<Fetch> {
        self.read(|group| group.get_range(name, offset, length))
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.read(|group| group.list(prefix, after, page_size))
    }
    fn confirms_absent(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        self.read(|group| group.confirms_absent(name))
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.resolve(false)?.delete(name)
    }
    fn delete_duplicate_index_container(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.resolve(false)?.delete_duplicate_index_container(name)
    }
    fn supports_range(&self) -> bool {
        true
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.read(|group| group.read_descriptor())
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.resolve(false)?.create_descriptor(bytes)
    }
    fn is_closed(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || self.source.is_closed()
    }
    fn content_available(&self) -> bool {
        !self.is_closed()
    }
    fn cancel_pending(&self) {
        self.cancelled.store(true, Ordering::Release);
        if let Ok(scopes) = self.scoped.lock() {
            if let Some(current) = scopes.current.as_ref().filter(|current| current.owned) {
                current.store.cancel_pending();
            }
            for retired in &scopes.retired {
                if let Some(store) = retired.upgrade() {
                    store.cancel_pending();
                }
            }
        }
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    #[test]
    fn cancellation_reaches_owned_directory_scope_without_poisoning_siblings() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        let id = StoreId::random();
        std::fs::create_dir(root.path().join("disk-a"))?;
        std::fs::create_dir(root.path().join("disk-b"))?;
        vault.add_store(StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: root.path().join("disk-a"),
                cloud_folder: false,
            },
        ))?;
        let owner =
            LiveVolumeStore::new(id, vault.vault_id()?, vault.volume_store_config_source()?)
                .map_err(sync_error)?;
        let sibling = LiveVolumeStore {
            id,
            vault_id: owner.vault_id,
            source: owner.source.clone(),
            cached: owner.cached.clone(),
            scoped: Mutex::default(),
            cancelled: AtomicBool::new(false),
        };
        let old = owner.resolve(false).map_err(sync_error)?;
        let sibling_io = sibling.resolve(false).map_err(sync_error)?;
        let raw = owner
            .cached
            .lock()
            .map_err(sync_error)?
            .as_ref()
            .ok_or_else(|| sync_error("missing shared root"))?
            .store
            .clone();
        vault.add_store(StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: root.path().join("disk-b"),
                cloud_folder: false,
            },
        ))?;
        let next = owner.resolve(false).map_err(sync_error)?;
        owner.cancel_pending();
        assert!(
            old.is_closed(),
            "previous in-flight scope must receive cancellation"
        );
        assert!(
            next.is_closed(),
            "current directory scope must receive cancellation"
        );
        assert!(!sibling_io.is_closed(), "another owner must remain usable");
        assert!(!raw.is_closed(), "the shared root must remain usable");
        assert!(!sibling.is_closed());
        assert!(owner.resolve(false).is_err());
        Ok(())
    }
    #[test]
    fn volume_scope_cancellation_does_not_poison_shared_reservations_or_other_owners() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        let mut volumes = Vec::new();
        for n in 0..2 {
            let path = root.path().join(format!("disk-{n}"));
            std::fs::create_dir(&path)?;
            let volume = VolumeConfig::new(path);
            crate::sync::volumes::set_volume_capacity_for_testing(
                &volume.path,
                Some(8 * 1024 * 1024),
            )
            .unwrap();
            volumes.push(volume);
        }
        let config = add_volume_store(
            &vault,
            volumes,
            2,
            cipherfs::core::ObjectNameEncoding::CURRENT,
        )?;
        let group = VolumeGroupStore::open(&config.location).map_err(sync_error)?;
        let a = group
            .scoped_transport()
            .ok_or_else(|| sync_error("volume group needs an owned cancellation scope"))?;
        let b = group
            .scoped_transport()
            .ok_or_else(|| sync_error("volume group needs an owned cancellation scope"))?;
        let locators = vault.pack_locator_index()?;
        assert!(
            a.prepare_file_placement(
                FileId([7; 16]),
                &[([7; 32], 5 * 1024 * 1024)],
                None,
                &locators,
            )
            .map_err(sync_error)?
            .is_some()
        );
        a.cancel_pending();
        let other_file = b.prepare_file_placement(
            FileId([8; 16]),
            &[([8; 32], 4 * 1024 * 1024)],
            None,
            &locators,
        );
        assert!(
            matches!(other_file, Err(ObjectStoreError::VolumeCapacity { .. })),
            "a sibling must retain outstanding ciphertext reservations after cancellation"
        );
        assert!(a.is_closed());
        assert!(!a.content_available());
        assert!(a.online_volume_ids().is_err());
        assert!(!b.is_closed());
        assert_eq!(
            b.online_volume_ids()
                .map_err(sync_error)?
                .map(|ids| ids.len()),
            Some(2)
        );
        assert!(!group.is_closed());
        assert_eq!(
            group
                .online_volume_ids()
                .map_err(sync_error)?
                .map(|ids| ids.len()),
            Some(2)
        );
        Ok(())
    }
    struct PrefetchProbe(std::sync::atomic::AtomicUsize);
    impl ObjectStore for PrefetchProbe {
        fn prefetch_content(&self, _name: &ObjectName) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn limits(&self) -> ObjectStoreLimits {
            ObjectStoreLimits::default()
        }
        fn put(&self, _name: &ObjectName, _payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
            Err(ObjectStoreError::Unsupported("probe writes"))
        }
        fn get(&self, _name: &ObjectName) -> ObjectStoreResult<Fetch> {
            Ok(Fetch::NotArrived)
        }
        fn list(
            &self,
            _prefix: &str,
            _after: Option<&str>,
            _page_size: usize,
        ) -> ObjectStoreResult<ObjectPage> {
            Err(ObjectStoreError::Unsupported("probe listing"))
        }
        fn delete(&self, _name: &ObjectName) -> ObjectStoreResult<()> {
            Err(ObjectStoreError::Unsupported("probe deletion"))
        }
    }
    #[test]
    fn optional_prefetch_is_forwarded_without_waiting_for_owner_caches_and_stops_on_close()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        let probe = Arc::new(PrefetchProbe(std::sync::atomic::AtomicUsize::new(0)));
        let store: Arc<dyn ObjectStore> = probe.clone();
        let owner = LiveVolumeStore {
            id: StoreId::random(),
            vault_id: vault.vault_id()?,
            source: vault.volume_store_config_source()?,
            cached: Arc::new(Mutex::new(None)),
            scoped: Mutex::new(ScopedCache {
                current: Some(ScopedStore {
                    root: store.clone(),
                    store,
                    owned: false,
                }),
                retired: Vec::new(),
            }),
            cancelled: AtomicBool::new(false),
        };
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, b"future-pack")?;
        let guard = owner.scoped.lock().map_err(sync_error)?;
        owner.prefetch_content(&name);
        assert_eq!(probe.0.load(Ordering::Relaxed), 0);
        drop(guard);
        let guard = owner.cached.lock().map_err(sync_error)?;
        owner.prefetch_content(&name);
        assert_eq!(
            probe.0.load(Ordering::Relaxed),
            1,
            "an available scope must receive the future-pack hint"
        );
        drop(guard);
        owner.cancel_pending();
        owner.prefetch_content(&name);
        assert_eq!(probe.0.load(Ordering::Relaxed), 1);
        Ok(())
    }
}
