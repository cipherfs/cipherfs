//! Removal of unanchored checkpoint manifests below the admitted head.
use crate::sync::{Fetch, ObjectName, ObjectStore, ObjectStoreError, ObjectStoreResult};
use cipherfs::core::Vault;
use cipherfs::core::index::{DeviceId, SegmentRef};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

const PAGE_SIZE: usize = 1000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointPruneReport {
    pub applied: bool,
    pub manifests_count: u64,
    pub kept_manifests_count: u64,
    pub deleted_manifests_count: u64,
    pub data_objects_count: u64,
    pub reachable_data_objects_count: u64,
    pub deleted_data_objects_count: u64,
    pub deleted_size_bytes: u64,
    pub unwalkable_manifests_count: u64,
    pub skipped_young_count: u64,
}

#[derive(Clone)]
struct ManifestEntry {
    name: ObjectName,
    bytes: Option<Vec<u8>>,
}

fn list_all(
    store: &dyn ObjectStore,
    prefix: &str,
) -> ObjectStoreResult<Vec<crate::sync::object_store::ObjectEntry>> {
    let mut result = Vec::new();
    let mut after = None;
    loop {
        let page = store.list(prefix, after.as_deref(), PAGE_SIZE)?;
        result.extend(page.entries);
        match page.next_after {
            Some(next) => after = Some(next),
            None => return Ok(result),
        }
    }
}

fn delete(
    store: &dyn ObjectStore,
    name: &ObjectName,
    deletion_refused: &mut Option<&mut bool>,
) -> ObjectStoreResult<()> {
    match store.delete(name) {
        Ok(()) => Ok(()),
        Err(ObjectStoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            if let Some(refused) = deletion_refused.as_deref_mut() {
                *refused = true;
            }
            Err(error)
        }
    }
}

fn walk_manifest_data_names(
    store: &dyn ObjectStore,
    vault: &Vault,
    item: &ManifestEntry,
) -> cipherfs::core::Result<BTreeSet<ObjectName>> {
    let bytes = item
        .bytes
        .as_deref()
        .ok_or_else(|| cipherfs::core::Error::not_found("Checkpoint manifest is unavailable"))?;
    vault.checkpoint_manifest_data_names(item.name, bytes, &mut |name| match store
        .get(name)
        .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?
    {
        Fetch::Found(bytes) => Ok(Some(bytes)),
        Fetch::NotArrived => Ok(None),
    })
}

fn strictly_below(candidate: &[SegmentRef], head: &[SegmentRef]) -> bool {
    candidate.iter().all(|tip| {
        head.binary_search_by_key(&tip.device, |other| other.device)
            .ok()
            .is_some_and(|index| {
                let other = &head[index];
                tip.seq < other.seq || (tip.seq == other.seq && tip.hash == other.hash)
            })
    }) && candidate != head
}

/// Prune unanchored manifests whose authenticated cut is strictly below the head.
pub fn prune_checkpoints(
    store: &dyn ObjectStore,
    vault: &Vault,
    apply: bool,
) -> ObjectStoreResult<CheckpointPruneReport> {
    prune_checkpoints_with_grace(store, vault, apply, Duration::from_secs(7 * 24 * 60 * 60))
}

pub fn prune_checkpoints_with_grace(
    store: &dyn ObjectStore,
    vault: &Vault,
    apply: bool,
    grace: Duration,
) -> ObjectStoreResult<CheckpointPruneReport> {
    prune_checkpoints_inner(store, vault, apply, grace, None, None)
}

pub(crate) fn prune_checkpoints_for_publisher(
    store: &dyn ObjectStore,
    vault: &Vault,
    apply: bool,
    grace: Duration,
    publisher: DeviceId,
    deletion_refused: &mut bool,
) -> ObjectStoreResult<CheckpointPruneReport> {
    prune_checkpoints_inner(
        store,
        vault,
        apply,
        grace,
        Some(publisher),
        Some(deletion_refused),
    )
}

fn prune_checkpoints_inner(
    store: &dyn ObjectStore,
    vault: &Vault,
    apply: bool,
    _grace: Duration,
    publisher_filter: Option<DeviceId>,
    mut deletion_refused: Option<&mut bool>,
) -> ObjectStoreResult<CheckpointPruneReport> {
    let anchors = vault
        .finality_anchors()
        .map_err(|error| ObjectStoreError::Io(std::io::Error::other(error)))?;
    let anchored: BTreeSet<_> = anchors.iter().map(|anchor| anchor.checkpoint).collect();
    let mut report = CheckpointPruneReport {
        applied: apply,
        ..Default::default()
    };
    let mut reachable = BTreeSet::new();
    for anchor in &anchors {
        let pages = anchor.canonical_bytes().and_then(|candidate| {
            vault.inspect_finality_retention_pages(&candidate, &mut |name| match store.get(&name) {
                Ok(Fetch::Found(bytes)) => Ok(Some(bytes)),
                Ok(Fetch::NotArrived) => Ok(None),
                Err(error) => Err(cipherfs::core::Error::Other(error.to_string())),
            })
        });
        match pages {
            Ok(pages) => reachable.extend(pages),
            Err(_) => report.unwalkable_manifests_count += 1,
        }
    }
    for entry in list_all(store, "c/")? {
        let Ok(name @ ObjectName::Checkpoint { publisher, .. }) =
            ObjectName::parse_checked(&entry.name)
        else {
            continue;
        };
        report.manifests_count += 1;
        let bytes = match store.get(&name)? {
            Fetch::Found(bytes) => Some(bytes),
            Fetch::NotArrived => None,
        };
        let can_delete = anchors.last().is_some_and(|head| {
            !anchored.contains(&name)
                && publisher_filter.is_none_or(|filter| filter == publisher)
                && bytes.as_deref().is_some_and(|bytes| {
                    vault
                        .inspect_checkpoint_manifest_claim(name, bytes, Default::default())
                        .ok()
                        .flatten()
                        .is_some_and(|claim| {
                            strictly_below(&claim.manifest.frontier, &head.frontier)
                        })
                })
        });
        if can_delete && apply {
            delete(store, &name, &mut deletion_refused)?;
            report.deleted_manifests_count += 1;
            report.deleted_size_bytes = report.deleted_size_bytes.saturating_add(entry.size_bytes);
        }
        if !can_delete {
            report.kept_manifests_count += 1;
            match walk_manifest_data_names(store, vault, &ManifestEntry { name, bytes }) {
                Ok(names) => reachable.extend(names),
                Err(_) => report.unwalkable_manifests_count += 1,
            }
        }
    }
    // A manifest listing cannot prove that a concurrent publisher has not
    // reused a shard before publishing its manifest. Keep data objects here.
    report.reachable_data_objects_count = reachable.len() as u64;
    report.data_objects_count = list_all(store, "k/")?
        .iter()
        .filter(|entry| {
            matches!(
                ObjectName::parse_checked(&entry.name),
                Ok(ObjectName::CheckpointData { .. })
            )
        })
        .count() as u64;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{Fetch, ObjectEntry, ObjectPage, ObjectStoreLimits, PutResult};
    use std::collections::BTreeMap;
    use std::io::Read;
    use std::sync::Mutex;
    use std::time::SystemTime;

    #[derive(Default)]
    struct TestStore {
        objects: Mutex<BTreeMap<ObjectName, Vec<u8>>>,
        created: Mutex<BTreeMap<ObjectName, SystemTime>>,
        refuse_delete: bool,
    }
    impl TestStore {
        fn insert(&self, name: ObjectName, bytes: Vec<u8>, created: SystemTime) {
            self.objects.lock().unwrap().insert(name, bytes);
            self.created.lock().unwrap().insert(name, created);
        }
    }
    impl ObjectStore for TestStore {
        fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
            let mut bytes = Vec::new();
            payload
                .read_to_end(&mut bytes)
                .map_err(ObjectStoreError::Io)?;
            self.objects.lock().unwrap().insert(*name, bytes);
            Ok(PutResult::Created)
        }
        fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
            Ok(self
                .objects
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .map_or(Fetch::NotArrived, Fetch::Found))
        }
        fn list(
            &self,
            prefix: &str,
            after: Option<&str>,
            page_size: usize,
        ) -> ObjectStoreResult<crate::sync::ObjectPage> {
            let objects = self.objects.lock().unwrap();
            let mut entries = objects
                .iter()
                .filter_map(|(name, bytes)| {
                    let text = name.to_string();
                    (text.starts_with(prefix) && after.is_none_or(|cursor| text.as_str() > cursor))
                        .then_some(ObjectEntry {
                            name: text,
                            size_bytes: bytes.len() as u64,
                        })
                })
                .collect::<Vec<_>>();
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            let next_after =
                (entries.len() > page_size).then(|| entries[page_size - 1].name.clone());
            entries.truncate(page_size);
            Ok(ObjectPage {
                entries,
                next_after,
            })
        }
        fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
            if self.refuse_delete {
                return Err(ObjectStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "delete refused",
                )));
            }
            self.objects.lock().unwrap().remove(name);
            Ok(())
        }
        fn limits(&self) -> ObjectStoreLimits {
            ObjectStoreLimits::default()
        }
        fn object_created_at(&self, name: &ObjectName) -> ObjectStoreResult<Option<SystemTime>> {
            Ok(self.created.lock().unwrap().get(name).copied())
        }
    }

    fn old() -> SystemTime {
        SystemTime::now() - Duration::from_secs(8 * 24 * 60 * 60)
    }
    fn shard() -> ObjectName {
        ObjectName::CheckpointData {
            hash: [9; 32],
            len: 116,
        }
    }

    #[test]
    fn prune_requires_a_strictly_earlier_checkpoint_cut() {
        use crate::core::index::DeviceId;

        let first = SegmentRef {
            device: DeviceId([1; 32]),
            seq: 2,
            hash: [2; 32],
        };
        let second = SegmentRef {
            device: DeviceId([2; 32]),
            seq: 1,
            hash: [3; 32],
        };
        let head = [first, second];
        assert!(!strictly_below(&head, &head));
        assert!(strictly_below(&[first], &head));
        let earlier = SegmentRef {
            seq: 1,
            hash: [1; 32],
            ..first
        };
        let later = SegmentRef { seq: 3, ..first };
        let fork = SegmentRef {
            hash: [4; 32],
            ..first
        };
        assert!(strictly_below(&[earlier, second], &head));
        assert!(!strictly_below(&[later], &head));
        assert!(!strictly_below(&[fork], &head));
    }

    #[test]
    fn prune_retains_data_without_a_cut_proof() -> ObjectStoreResult<()> {
        let root = tempfile::tempdir().map_err(ObjectStoreError::Io)?;
        let vault = Vault::create(root.path(), "pw")
            .map_err(|_| ObjectStoreError::Transport("vault setup"))?;
        let store = TestStore::default();
        store.insert(shard(), vec![1; 116], old());
        let dry = prune_checkpoints_with_grace(
            &store,
            &vault,
            false,
            Duration::from_secs(7 * 24 * 60 * 60),
        )?;
        assert_eq!(dry.data_objects_count, 1);
        assert_eq!(dry.deleted_data_objects_count, 0);
        assert!(matches!(store.get(&shard())?, Fetch::Found(_)));
        let applied = prune_checkpoints_with_grace(
            &store,
            &vault,
            true,
            Duration::from_secs(7 * 24 * 60 * 60),
        )?;
        assert_eq!(applied.deleted_data_objects_count, 0);
        assert!(matches!(store.get(&shard())?, Fetch::Found(_)));
        Ok(())
    }

    #[test]
    fn young_checkpoint_data_is_kept() -> ObjectStoreResult<()> {
        let root = tempfile::tempdir().map_err(ObjectStoreError::Io)?;
        let vault = Vault::create(root.path(), "pw")
            .map_err(|_| ObjectStoreError::Transport("vault setup"))?;
        let store = TestStore::default();
        let name = shard();
        store.insert(name, vec![1], SystemTime::now());
        let report = prune_checkpoints_with_grace(
            &store,
            &vault,
            true,
            Duration::from_secs(7 * 24 * 60 * 60),
        )?;
        assert_eq!(report.deleted_data_objects_count, 0);
        assert_eq!(report.skipped_young_count, 0);
        assert!(matches!(store.get(&name)?, Fetch::Found(_)));
        Ok(())
    }

    #[test]
    fn unwalkable_kept_manifest_prevents_every_data_deletion() -> ObjectStoreResult<()> {
        let root = tempfile::tempdir().map_err(ObjectStoreError::Io)?;
        let vault = Vault::create(root.path(), "pw")
            .map_err(|_| ObjectStoreError::Transport("vault setup"))?;
        let store = TestStore::default();
        let manifest =
            ObjectName::checkpoint(cipherfs::core::index::DeviceId([3; 32]), 1, b"bad manifest")
                .map_err(|_| ObjectStoreError::Transport("name setup"))?;
        store.insert(manifest, b"bad manifest".to_vec(), old());
        store.insert(shard(), vec![1; 116], old());
        let report = prune_checkpoints_with_grace(&store, &vault, true, Duration::ZERO)?;
        assert_eq!(report.unwalkable_manifests_count, 1);
        assert_eq!(report.deleted_data_objects_count, 0);
        assert!(matches!(store.get(&shard())?, Fetch::Found(_)));
        Ok(())
    }

    #[test]
    fn unverified_manifests_never_trigger_delete() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "pw").unwrap();
        let store = TestStore {
            refuse_delete: true,
            ..Default::default()
        };
        let publisher = DeviceId([4; 32]);
        for name in [
            ObjectName::checkpoint(publisher, 1, b"old manifest").unwrap(),
            ObjectName::checkpoint(publisher, 2, b"new manifest").unwrap(),
        ] {
            store.insert(name, b"invalid manifest".to_vec(), old());
        }
        let name = shard();
        store.insert(name, vec![1], old());
        assert!(prune_checkpoints_with_grace(&store, &vault, true, Duration::ZERO).is_ok());
        assert!(matches!(store.get(&name).unwrap(), Fetch::Found(_)));
        let mut deletion_refused = false;
        assert!(
            prune_checkpoints_for_publisher(
                &store,
                &vault,
                true,
                Duration::ZERO,
                DeviceId([4; 32]),
                &mut deletion_refused,
            )
            .is_ok()
        );
        assert!(!deletion_refused);
        assert!(matches!(store.get(&name).unwrap(), Fetch::Found(_)));
    }

    #[test]
    fn publisher_cleanup_keeps_foreign_manifests_and_their_data_safe() -> ObjectStoreResult<()> {
        let root = tempfile::tempdir().map_err(ObjectStoreError::Io)?;
        let vault = Vault::create(root.path(), "pw")
            .map_err(|_| ObjectStoreError::Transport("vault setup"))?;
        let store = TestStore::default();
        let publisher = DeviceId([4; 32]);
        let foreign = DeviceId([5; 32]);
        let old_own = ObjectName::checkpoint(publisher, 1, b"old own manifest")
            .map_err(|_| ObjectStoreError::Transport("manifest name"))?;
        let newest_own = ObjectName::checkpoint(publisher, 2, b"new own manifest")
            .map_err(|_| ObjectStoreError::Transport("manifest name"))?;
        let foreign_manifest = ObjectName::checkpoint(foreign, 1, b"foreign manifest")
            .map_err(|_| ObjectStoreError::Transport("manifest name"))?;
        for name in [old_own, newest_own, foreign_manifest] {
            store.insert(name, b"invalid manifest".to_vec(), old());
        }
        let data = shard();
        store.insert(data, vec![1], old());
        let mut deletion_refused = false;
        let report = prune_checkpoints_for_publisher(
            &store,
            &vault,
            true,
            Duration::ZERO,
            publisher,
            &mut deletion_refused,
        )?;
        assert!(!deletion_refused);
        assert_eq!(report.deleted_manifests_count, 0);
        assert!(matches!(store.get(&old_own)?, Fetch::Found(_)));
        assert!(matches!(store.get(&newest_own)?, Fetch::Found(_)));
        assert!(matches!(store.get(&foreign_manifest)?, Fetch::Found(_)));
        assert!(matches!(store.get(&data)?, Fetch::Found(_)));
        Ok(())
    }
}
