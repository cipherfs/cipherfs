//! Vault access to device-local content policy, peer routes and stores.

use super::Vault;
use crate::core::index::StoreId;
use crate::core::storage::local_policy::{LocalContentPolicy, StoreConfig};
use crate::core::{Error, Result};

impl Vault {
    fn local_db<T>(
        &self,
        operation: impl FnOnce(&crate::core::storage::MetadataStore) -> Result<T>,
    ) -> Result<T> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Error::Locked("Failed to acquire vault lock".into()))?;
        inner.check()?;
        operation(&inner.db)
    }

    /// This device's pinned directories and read-cache budget.
    pub fn local_content_policy(&self) -> Result<LocalContentPolicy> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.local_db(|db| db.local_content_policy())
        })
    }

    /// Persist local choices without changing the shared index. Content
    /// activity listeners schedule fetching pins and partial-device eviction.
    pub fn set_local_content_policy(&self, policy: &LocalContentPolicy) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            inner.db.set_local_content_policy(policy)?;
            let activity = inner.content_activity.clone();
            drop(inner);
            activity.notify();
            Ok(())
        })
    }

    /// Pin a directory: a partial device fetches and keeps its current content.
    pub fn pin_directory(&self, directory: &str) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            let mut policy = inner.db.local_content_policy()?;
            policy.pin(directory)?;
            inner.db.set_local_content_policy(&policy)?;
            let activity = inner.content_activity.clone();
            drop(inner);
            activity.notify();
            Ok(())
        })
    }

    /// Unpin a directory; returns whether it was pinned.
    pub fn unpin_directory(&self, directory: &str) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            let mut policy = inner.db.local_content_policy()?;
            let removed = policy.unpin(directory);
            if removed {
                inner.db.set_local_content_policy(&policy)?;
                let activity = inner.content_activity.clone();
                drop(inner);
                activity.notify();
            }
            Ok(removed)
        })
    }

    /// Read this client's background synchronization peer routes.
    ///
    /// Routes are opaque to the core, encrypted with a local key and never
    /// enter the shared index, so each replica keeps its own peer list.
    pub fn local_sync_peers(&self) -> Result<Vec<String>> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let result = self.local_sync_peers_operational_snapshot();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// The same routes without an access-audit record, for status polling only.
    ///
    /// Status reports counters, frontiers and peer identities; the web layer
    /// exempts it from audit so a poller cannot grow the audit stream.
    pub fn local_sync_peers_for_status(&self) -> Result<Vec<String>> {
        self.local_sync_peers_operational_snapshot()
    }

    /// Read saved routes for operational polling without access-audit events.
    /// Configuration access outside polling uses `local_sync_peers`.
    pub fn local_sync_peers_operational_snapshot(&self) -> Result<Vec<String>> {
        self.local_db(|db| db.local_sync_peers())
    }

    /// Replace this client's background peer routes without a sync change.
    pub fn set_local_sync_peers(&self, peers: &[String]) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.local_db(|db| db.set_local_sync_peers(peers))
        })
    }

    /// Stores configured on this device.
    pub fn stores(&self) -> Result<Vec<StoreConfig>> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let result: Result<Vec<StoreConfig>> = (|| self.local_db(|db| db.local_stores()))();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Add or replace (by identity) a configured store.
    pub fn add_store(&self, mut store: StoreConfig) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            store.location.detect_cloud_folder();
            let full = self.role()? == crate::core::Role::Full;
            self.local_db(|db| {
                super::full_storage::validate_announced_location(db, &store.location)?;
                super::cache_storage::validate_location(&self.path, &db.read()?, &store.location)?;
                let mut stores = db.local_stores()?;
                let new = stores.iter().all(|existing| existing.id != store.id);
                let id = store.id;
                stores.retain(|existing| {
                    existing.id != store.id && existing.location != store.location
                });
                stores.push(store);
                db.set_local_stores(&stores)?;
                // A store added at any time receives every pack this Full holds;
                // with nothing held yet there is nothing to offer.
                if new
                    && full
                    && !super::full_storage::catalogue_page(&db.read()?, None, 1)?.is_empty()
                {
                    let tx = db.write()?;
                    super::remote_packs::start_store_backfill(&tx, &id)?;
                    tx.commit()?;
                }
                Ok(())
            })
        })
    }

    /// Remove a configured store; returns whether it was configured.
    pub fn remove_store(&self, id: &StoreId) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.local_db(|db| {
                let mut stores = db.local_stores()?;
                let before = stores.len();
                stores.retain(|existing| existing.id != *id);
                if stores.len() == before {
                    return Ok(false);
                }
                db.set_local_stores(&stores)?;
                let tx = db.write()?;
                super::remote_packs::end_store_backfill(&tx, id)?;
                tx.commit()?;
                Ok(true)
            })
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn store_reclaimer_is_local_validated_and_removed_with_store() {
        use crate::core::storage::{CredentialReference, local_policy::StoreLocation};
        use crate::core::vault::StoreReclaimer;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        let directory = StoreConfig::new(
            StoreId([1; 16]),
            StoreLocation::Directory {
                path: root.path().join("store"),
                cloud_folder: false,
            },
        );
        let s3 = StoreConfig::new(
            StoreId([2; 16]),
            StoreLocation::S3 {
                bucket: "bucket".into(),
                region: "region".into(),
                endpoint: None,
                prefix: None,
            },
        );
        let cloud = StoreConfig::new(
            StoreId([3; 16]),
            StoreLocation::Directory {
                path: root.path().join("cloud"),
                cloud_folder: true,
            },
        );
        let webdav = StoreConfig::new(
            StoreId([4; 16]),
            StoreLocation::WebDav {
                endpoint_url: "https://example.invalid/".into(),
            },
        );
        let volumes = StoreConfig::new(
            StoreId([5; 16]),
            StoreLocation::Volumes {
                volumes: vec![crate::core::storage::local_policy::VolumeConfig::new(
                    root.path().join("volume"),
                )],
                copies: 1,
            },
        );
        let reference = StoreReclaimer::Credential(CredentialReference {
            source: "test".into(),
            name: "reclaimer".into(),
        });
        let state = vault.local_frontier().unwrap();
        assert!(vault.store_reclaimer(&directory.id).is_err());
        assert!(vault.set_store_reclaimer(&directory.id, None).is_err());
        for store in [&directory, &s3, &cloud, &webdav, &volumes] {
            vault.add_store(store.clone()).unwrap();
        }
        for store in [&directory, &cloud, &volumes] {
            vault
                .set_store_reclaimer(&store.id, Some(StoreReclaimer::SameAccess))
                .unwrap();
            assert_eq!(
                vault.store_reclaimer(&store.id).unwrap(),
                Some(StoreReclaimer::SameAccess)
            );
            assert!(
                vault
                    .set_store_reclaimer(&store.id, Some(reference.clone()))
                    .is_err()
            );
        }
        for store in [&s3, &webdav] {
            assert!(
                vault
                    .set_store_reclaimer(&store.id, Some(StoreReclaimer::SameAccess))
                    .is_err()
            );
            vault
                .set_store_reclaimer(&store.id, Some(reference.clone()))
                .unwrap();
            assert_eq!(
                vault.store_reclaimer(&store.id).unwrap(),
                Some(reference.clone())
            );
        }
        assert_eq!(vault.local_frontier().unwrap(), state);
        let pending = crate::core::vault::PendingDevice::new("replica").unwrap();
        let bundle = vault.enroll_device(&pending.request().unwrap()).unwrap();
        let replica = pending
            .complete(
                root.path().join("replica"),
                "password",
                &bundle,
                Default::default(),
            )
            .unwrap();
        replica.add_store(directory.clone()).unwrap();
        assert_eq!(replica.store_reclaimer(&directory.id).unwrap(), None);
        drop(vault);
        let vault = Vault::open(&path, "password").unwrap();
        assert_eq!(
            vault.store_reclaimer(&directory.id).unwrap(),
            Some(StoreReclaimer::SameAccess)
        );
        assert_eq!(vault.store_reclaimer(&s3.id).unwrap(), Some(reference));
        assert!(vault.remove_store(&directory.id).unwrap());
        vault.add_store(directory.clone()).unwrap();
        assert_eq!(vault.store_reclaimer(&directory.id).unwrap(), None);
    }

    #[test]
    fn local_policy_does_not_change_shared_state_or_existing_content() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        vault
            .write_file("retained/file", b"keep this locally")
            .unwrap();
        let entries = vault.list_entries().unwrap();
        let state = vault.local_frontier().unwrap();
        let mut policy = LocalContentPolicy::default();
        policy.pin("retained").unwrap();
        vault.set_local_content_policy(&policy).unwrap();
        assert_eq!(vault.list_entries().unwrap(), entries);
        assert_eq!(vault.local_frontier().unwrap(), state);
        drop(vault);
        let vault = Vault::open(&path, "password").unwrap();
        assert_eq!(vault.local_content_policy().unwrap(), policy);
        assert!(vault.unpin_directory("retained").unwrap());
        policy.unpin("retained");
        assert_eq!(vault.local_content_policy().unwrap(), policy);
        assert_eq!(
            vault.read_file("retained/file").unwrap(),
            b"keep this locally"
        );
        assert_eq!(vault.list_entries().unwrap(), entries);
        assert_eq!(vault.local_frontier().unwrap(), state);
    }

    #[test]
    fn concurrent_pins_and_unpins_preserve_other_updates_and_survive_reopen() {
        const WORKERS: usize = 4;
        const ROUNDS: usize = 8;

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        let state = vault.local_frontier().unwrap();
        let mut policy = LocalContentPolicy {
            pinned_directories: Vec::new(),
            read_cache_max_bytes: 123_456,
        };
        policy.pin("retained").unwrap();
        let mut expected = policy.clone();
        for worker in 0..WORKERS {
            for round in 0..ROUNDS {
                policy.pin(&format!("remove/{worker}/{round}")).unwrap();
                expected.pin(&format!("added/{worker}/{round}")).unwrap();
            }
        }
        vault.set_local_content_policy(&policy).unwrap();

        let barrier = std::sync::Barrier::new(WORKERS);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..WORKERS)
                .map(|worker| {
                    let vault = vault.clone();
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let mut outcomes = Vec::with_capacity(ROUNDS);
                        for round in 0..ROUNDS {
                            barrier.wait();
                            let pinned = vault.pin_directory(&format!("added/{worker}/{round}"));
                            barrier.wait();
                            let unpinned =
                                vault.unpin_directory(&format!("remove/{worker}/{round}"));
                            // Finish every barrier phase before checking operation errors.
                            outcomes.push((pinned, unpinned));
                        }
                        outcomes
                    })
                })
                .collect();
            let outcomes: Vec<_> = workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect();
            for outcomes in outcomes {
                for (pinned, unpinned) in outcomes {
                    pinned.unwrap();
                    assert!(unpinned.unwrap());
                }
            }
        });

        assert_eq!(vault.local_content_policy().unwrap(), expected);
        assert_eq!(vault.local_frontier().unwrap(), state);
        vault.close().unwrap();
        let reopened = Vault::open(&path, "password").unwrap();
        assert_eq!(reopened.local_content_policy().unwrap(), expected);
        assert_eq!(reopened.local_frontier().unwrap(), state);
    }

    #[test]
    fn sync_peers_are_local_encrypted_and_survive_reopen() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        assert!(vault.local_sync_peers().unwrap().is_empty());
        let state = vault.local_frontier().unwrap();
        let peers = vec!["peer-route-secret-a".to_owned(), "peer-b".to_owned()];
        vault.set_local_sync_peers(&peers).unwrap();
        assert_eq!(vault.local_frontier().unwrap(), state);
        assert!(vault.set_local_sync_peers(&[String::new()]).is_err());
        assert!(
            vault
                .set_local_sync_peers(&vec!["peer".to_owned(); 65])
                .is_err()
        );
        let replica = {
            let pending = crate::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&vault).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        root.path().join("replica"),
                        "password",
                        &bundle,
                        crate::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap();
        assert!(replica.local_sync_peers().unwrap().is_empty());
        vault.clone().close().unwrap();
        assert!(matches!(vault.local_sync_peers(), Err(Error::Locked(_))));
        drop(vault);
        fn contains(directory: &std::path::Path, needle: &[u8]) -> bool {
            std::fs::read_dir(directory).unwrap().any(|entry| {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    contains(&path, needle)
                } else {
                    let bytes = std::fs::read(path).unwrap();
                    bytes.windows(needle.len()).any(|window| window == needle)
                }
            })
        }
        assert!(!contains(&path, b"peer-route-secret-a"));
        let vault = Vault::open(&path, "password").unwrap();
        assert_eq!(vault.local_sync_peers().unwrap(), peers);
    }

    #[test]
    fn stores_are_local_and_replace_by_identity() {
        use crate::core::storage::local_policy::StoreLocation;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        let state = vault.local_frontier().unwrap();
        let store = StoreConfig {
            creation_layout: None,
            name_encoding: crate::core::ObjectNameEncoding::CURRENT,
            credential_ref: None,
            id: StoreId([7; 16]),
            location: StoreLocation::Directory {
                cloud_folder: false,
                path: root.path().join("store-secret-folder"),
            },
        };
        vault.add_store(store.clone()).unwrap();
        vault.add_store(store.clone()).unwrap();
        assert_eq!(vault.stores().unwrap(), vec![store.clone()]);
        assert_eq!(vault.local_frontier().unwrap(), state);
        drop(vault);
        let vault = Vault::open(&path, "password").unwrap();
        assert_eq!(vault.stores().unwrap(), vec![store.clone()]);
        assert!(vault.remove_store(&store.id).unwrap());
        assert!(!vault.remove_store(&store.id).unwrap());
        assert!(vault.stores().unwrap().is_empty());
    }

    #[test]
    fn cloud_folder_configuration_survives_reopen() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "pw").unwrap();
        let store = StoreConfig::new(
            StoreId([9; 16]),
            crate::core::storage::StoreLocation::Directory {
                path: root.path().join("cloud"),
                cloud_folder: true,
            },
        );
        vault.add_store(store.clone()).unwrap();
        drop(vault);
        let vault = Vault::open(&path, "pw").unwrap();
        assert_eq!(vault.stores().unwrap(), vec![store]);
    }
}
