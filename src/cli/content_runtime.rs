//! One owner for CLI content sources and their background synchronization.

use cipherfs::core::Vault;
use std::io;
use std::path::Path;
use std::sync::Arc;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(crate) struct ContentRuntime {
    // First field: revoke before other fields drop and release owner leases.
    #[cfg(feature = "sync")]
    credentials: crate::credential_owner::OwnedCredentials,
    vault: Arc<Vault>,
    #[cfg(feature = "sync")]
    synchronization: Arc<cipherfs::sync::BackgroundSync>,
}

impl ContentRuntime {
    pub(crate) async fn open(path: &Path, password: &str, peer: Option<String>) -> Result<Self> {
        Self::open_with_options(path, password, peer, crate::artifact_options::current()).await
    }
    pub(crate) async fn open_with_options(
        path: &Path,
        password: &str,
        peer: Option<String>,
        artifact_options: cipherfs::core::LocalArtifactOptions,
    ) -> Result<Self> {
        #[cfg(not(feature = "sync"))]
        let _ = artifact_options;
        #[cfg(feature = "sync")]
        let credentials = crate::credential_owner::OwnedCredentials::environment_default();
        let vault = Arc::new(Vault::open(path, password)?);
        let saved = vault.local_sync_peers()?;
        #[cfg(not(feature = "iroh-p2p"))]
        if peer.is_some() || !saved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "configured P2P peers require the iroh-p2p feature",
            )
            .into());
        }
        #[cfg(not(feature = "sync"))]
        if !vault.stores()?.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "configured stores require the sync feature",
            )
            .into());
        }
        #[cfg(not(feature = "webdav"))]
        if vault.stores()?.iter().any(|store| {
            matches!(
                &store.location,
                cipherfs::core::storage::StoreLocation::WebDav { .. }
            )
        }) {
            return Err("configured WebDAV stores require the webdav feature".into());
        }
        #[cfg(all(feature = "sync", not(feature = "s3")))]
        if vault.stores()?.iter().any(|config| {
            matches!(
                config.location,
                cipherfs::core::storage::StoreLocation::S3 { .. }
            )
        }) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "configured S3 stores require the s3 feature",
            )
            .into());
        }
        #[cfg(feature = "sync")]
        {
            let stores = {
                let worker_vault = vault.clone();
                let context = credentials.context();
                crate::spawn_audit_worker(move || {
                    cipherfs::sync::configured_background_stores_with_credential_context(
                        &worker_vault,
                        context,
                    )
                })
                .await??
            };
            #[cfg(feature = "iroh-p2p")]
            let peers = {
                let mut peers = std::collections::BTreeMap::new();
                for route in saved.into_iter().chain(peer) {
                    let address: cipherfs::sync::NodeAddr =
                        cipherfs::sync::node_addr_from_json(&route).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "saved or explicit P2P peer must be a NodeAddr JSON document",
                            )
                        })?;
                    peers.insert(address.node_id, address);
                }
                peers.into_values().collect::<Vec<_>>()
            };
            let options = cipherfs::sync::BackgroundSyncOptions {
                stores,
                #[cfg(feature = "iroh-p2p")]
                relay: if peers.iter().any(|address| address.relay_url().is_some()) {
                    cipherfs::sync::RelayConfig::default_relay()
                } else {
                    cipherfs::sync::RelayConfig::no_relay()
                },
                #[cfg(feature = "iroh-p2p")]
                peers: peers.clone(),
                ..Default::default()
            };
            let synchronization = Arc::new(
                cipherfs::sync::BackgroundSync::start(
                    vault.clone(),
                    options,
                    artifact_options.logical_limits(),
                )
                .await?,
            );
            #[cfg(feature = "iroh-p2p")]
            {
                // Probe cold peers independently; unavailable routes never
                // delay a reachable route behind a series of offline peers.
                let mut connections = tokio::task::JoinSet::new();
                for address in peers {
                    let synchronization = synchronization.clone();
                    connections
                        .spawn(async move { synchronization.connect_content_peer(address).await });
                }
                while let Some(result) = connections.join_next().await {
                    if let Ok(Err(_error)) = result {
                        tracing::warn!(
                            error_code = "content_peer_unavailable",
                            "Configured content peer is unavailable"
                        );
                    }
                }
            }
            Ok(Self {
                credentials,
                vault,
                synchronization,
            })
        }
        #[cfg(not(feature = "sync"))]
        Ok(Self { vault })
    }

    pub(crate) fn vault(&self) -> Arc<Vault> {
        self.vault.clone()
    }

    /// Complete cleanup before returning, including after a failed operation.
    pub(crate) async fn shutdown(self) -> Result<()> {
        #[cfg(feature = "sync")]
        {
            self.credentials.close();
            self.synchronization.shutdown().await?;
        }
        // A short command can stop before its scheduled content round runs.
        // Drain workers first, then enforce the budget without fetching.
        self.vault.evict_read_cache()?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cipherfs::core::storage::{StoreConfig, StoreLocation};

    fn add_directory(vault: &Vault, path: &Path) {
        vault
            .add_store(StoreConfig {
                creation_layout: None,
                name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                credential_ref: None,
                id: cipherfs::core::StoreId::random(),
                location: StoreLocation::Directory {
                    cloud_folder: false,
                    path: path.into(),
                },
            })
            .unwrap();
    }

    #[tokio::test]
    async fn short_lived_content_runtime_enforces_budget_after_draining_without_fetching() {
        use cipherfs::core::index::Role;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        vault.set_role(Role::Partial).unwrap();
        vault
            .write_file("confirmed", b"cached and confirmed")
            .unwrap();
        let units = vault.content_units("confirmed").unwrap();
        let store = cipherfs::core::StoreId::random();
        let pack = vault.flush_remote_pack(true).unwrap().unwrap();
        vault.publish_remote_pack_uploads(&store, &[pack]).unwrap();
        vault.flush_pending_records().unwrap();
        let frontier = vault
            .local_frontier()
            .unwrap()
            .into_iter()
            .map(|entry| (entry.device, entry.seq))
            .collect();
        vault.set_store_marks_for(&store, &frontier, true).unwrap();
        vault.write_file("unconfirmed", b"must remain").unwrap();
        let mut policy = vault.local_content_policy().unwrap();
        policy.read_cache_max_bytes = 0;
        vault.set_local_content_policy(&policy).unwrap();
        drop(vault);
        // A current-thread runtime cannot execute the spawned content worker
        // before this synchronous read returns and shutdown signals it to stop.
        let runtime = ContentRuntime::open(&path, "password", None).await.unwrap();
        assert_eq!(
            runtime.vault().read_file("confirmed").unwrap(),
            b"cached and confirmed"
        );
        runtime.shutdown().await.unwrap();
        let vault = Vault::open(&path, "password").unwrap();
        assert!(
            units
                .iter()
                .all(|unit| vault.get_cached_ciphertext(unit).unwrap().is_none()),
            "shutdown cancelled the scheduled round before enforcing the read cache budget"
        );
        assert_eq!(vault.read_file("unconfirmed").unwrap(), b"must remain");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_content_runtime_shutdown_releases_vault() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        vault.write_file("local", b"offline content").unwrap();
        drop(vault);
        let runtime = ContentRuntime::open(&path, "password", None).await.unwrap();
        let vault = runtime.vault();
        let observed = Arc::downgrade(&vault);
        assert_eq!(vault.read_file("local").unwrap(), b"offline content");
        drop(vault);
        runtime.shutdown().await.unwrap();
        assert!(
            observed.upgrade().is_none(),
            "shutdown still owns the Vault"
        );
        Vault::open(&path, "password").unwrap();
    }

    #[cfg(feature = "sync")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unavailable_store_preserves_local_reads_and_retries_after_recovery() {
        use tokio::time::{Duration, timeout};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let store = root.path().join("temporarily-offline");
        let vault = Vault::create(&path, "password").unwrap();
        vault.write_file("local", b"offline content").unwrap();
        add_directory(&vault, &store);
        drop(vault);
        let runtime = ContentRuntime::open(&path, "password", None).await.unwrap();
        assert_eq!(
            runtime.vault().read_file("local").unwrap(),
            b"offline content"
        );
        assert_eq!(runtime.synchronization.store_status().len(), 1);
        std::fs::create_dir(&store).unwrap();
        runtime.synchronization.notify_change();
        timeout(Duration::from_secs(10), async {
            while runtime.synchronization.store_status()[0].successful_sync_count == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("unavailable configured store was dropped instead of retried");
        let observed = Arc::downgrade(&runtime.vault());
        runtime.shutdown().await.unwrap();
        assert!(observed.upgrade().is_none());
        Vault::open(&path, "password").unwrap();
    }

    #[cfg(feature = "sync")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_content_runtime_stops_workers_and_releases_vault() {
        use tokio::time::{Duration, timeout};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let store = root.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let vault = Vault::create(&path, "password").unwrap();
        add_directory(&vault, &store);
        drop(vault);
        let runtime = ContentRuntime::open(&path, "password", None).await.unwrap();
        let observed = Arc::downgrade(&runtime.vault());
        drop(runtime);
        timeout(Duration::from_secs(10), async {
            // The last Arc's destructor may still be releasing redb after a
            // Weak stops upgrading. Wait for the actual database lock release.
            while Vault::open(&path, "password").is_err() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("dropped runtime left background Vault owners alive");
        assert!(observed.upgrade().is_none());
        Vault::open(&path, "password").unwrap();
    }

    #[cfg(not(feature = "iroh-p2p"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn saved_peers_are_not_ignored_without_p2p_feature() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "password").unwrap();
        vault
            .set_local_sync_peers(&["configured peer".into()])
            .unwrap();
        drop(vault);
        let error = ContentRuntime::open(root.path(), "password", None)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("iroh-p2p"));
        Vault::open(root.path(), "password").unwrap();
    }

    /// What one endpoint bind costs here. Startup binds before it returns,
    /// and in a Windows session without WMI access the default-route lookup
    /// alone takes five seconds.
    #[cfg(feature = "iroh-p2p")]
    async fn endpoint_bind_cost(root: &Path) -> std::time::Duration {
        use cipherfs::sync::{P2pSyncNode, RelayConfig};
        let vault = Arc::new(Vault::create(root.join("bind-cost"), "password").unwrap());
        let started = std::time::Instant::now();
        let node = P2pSyncNode::bind(vault, RelayConfig::no_relay())
            .await
            .unwrap();
        let cost = started.elapsed();
        node.shutdown().await.unwrap();
        cost
    }

    #[cfg(feature = "iroh-p2p")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unavailable_saved_peer_does_not_delay_foreground_runtime_for_reconnect() {
        use cipherfs::sync::{NodeAddr, P2pSyncNode, RelayConfig};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Arc::new(Vault::create(&path, "password").unwrap());
        vault
            .write_file("local", b"local read remains available")
            .unwrap();
        let peer_vault = Arc::new(Vault::create(root.path().join("peer"), "password").unwrap());
        // Startup binds its own endpoint too; allow what one bind costs here.
        let bind_started = std::time::Instant::now();
        let peer = P2pSyncNode::bind(peer_vault, RelayConfig::no_relay())
            .await
            .unwrap();
        let bind_cost = bind_started.elapsed();
        let address = peer.node_addr().await.unwrap();
        let address = NodeAddr::new(peer.node_id())
            .with_direct_addresses(address.direct_addresses().copied());
        peer.shutdown().await.unwrap();
        vault
            .set_local_sync_peers(&[cipherfs::sync::node_addr_to_json(&address).unwrap()])
            .unwrap();
        drop(vault);
        let started = std::time::Instant::now();
        let runtime = ContentRuntime::open(&path, "password", None).await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(
            runtime.vault().read_file("local").unwrap(),
            b"local read remains available"
        );
        assert_eq!(runtime.synchronization.status().await.len(), 1);
        runtime.shutdown().await.unwrap();
        assert!(
            elapsed < std::time::Duration::from_secs(3) + bind_cost,
            "foreground startup waited for background reconnect: {elapsed:?}"
        );
        Vault::open(&path, "password").unwrap();
    }

    #[cfg(feature = "iroh-p2p")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn many_unavailable_saved_peers_share_the_foreground_probe_window() {
        use cipherfs::sync::{NodeAddr, NodeId};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        vault.write_file("local", b"local body").unwrap();
        // Keep the UDP destination open but silent for every configured peer.
        let destination = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = destination.local_addr().unwrap();
        let peers = (0..=u8::MAX)
            .filter_map(|seed| NodeId::from_bytes(&[seed; 32]).ok())
            .take(64)
            .map(|node| {
                cipherfs::sync::node_addr_to_json(
                    &NodeAddr::new(node).with_direct_addresses([address]),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(peers.len(), 64);
        vault.set_local_sync_peers(&peers).unwrap();
        drop(vault);
        let bind_cost = endpoint_bind_cost(root.path()).await;
        let started = std::time::Instant::now();
        let runtime = ContentRuntime::open(&path, "password", None).await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(runtime.vault().read_file("local").unwrap(), b"local body");
        assert_eq!(runtime.synchronization.status().await.len(), peers.len());
        runtime.shutdown().await.unwrap();
        assert!(
            elapsed < std::time::Duration::from_secs(3) + bind_cost,
            "foreground startup serialized silent peer probes: {elapsed:?}"
        );
        Vault::open(&path, "password").unwrap();
    }

    #[cfg(feature = "iroh-p2p")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_saved_peer_configuration_fails_without_leaking_vault() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "password").unwrap();
        vault
            .set_local_sync_peers(&["invalid peer document".into()])
            .unwrap();
        drop(vault);
        let error = ContentRuntime::open(root.path(), "password", None)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("NodeAddr JSON"));
        Vault::open(root.path(), "password").unwrap();
    }

    #[cfg(not(feature = "sync"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn configured_stores_are_not_ignored_without_sync_feature() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        add_directory(&vault, &root.path().join("store"));
        drop(vault);
        let error = ContentRuntime::open(&path, "password", None)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("sync feature"));
        Vault::open(&path, "password").unwrap();
    }

    #[cfg(all(feature = "sync", not(feature = "s3")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn configured_s3_store_is_not_ignored_without_s3_feature() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "password").unwrap();
        vault
            .add_store(StoreConfig {
                creation_layout: None,
                name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                credential_ref: None,
                id: cipherfs::core::StoreId::random(),
                location: StoreLocation::S3 {
                    bucket: "fixture".into(),
                    region: "us-east-1".into(),
                    endpoint: None,
                    prefix: None,
                },
            })
            .unwrap();
        drop(vault);
        let error = ContentRuntime::open(root.path(), "password", None)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("s3 feature"));
        Vault::open(root.path(), "password").unwrap();
    }
}
