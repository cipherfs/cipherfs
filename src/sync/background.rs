//! Owned background synchronization: independent peer and store loops and
//! one content task.
//!
//! Every loop exchanges index segments and wakes the content task, which
//! fetches what this device should hold (everything on a full device,
//! pinned directories on a partial one) from every connected peer and
//! store, then lets the loops publish the new position.

#[cfg(feature = "iroh-p2p")]
use crate::sync::{NodeAddr, NodeId};
use crate::sync::{
    ObjectStoreError, StoreMaintenanceOptions, StoreTarget, SyncEngineError, VaultSyncEngine,
};
#[cfg(feature = "iroh-p2p")]
use crate::sync::{P2pSyncError, P2pSyncNode, P2pSyncReport, RelayConfig};
use cipherfs::core::vault::ContentActivitySubscription;
use cipherfs::core::{ContentFetchOptions, Error, LogicalArtifactLimits, Vault};
#[cfg(feature = "iroh-p2p")]
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Background setup and shutdown errors retain the P2P error API when enabled.
#[cfg(feature = "iroh-p2p")]
pub type BackgroundSyncError = P2pSyncError;

/// Store-only background setup and shutdown errors.
#[cfg(not(feature = "iroh-p2p"))]
#[derive(Debug, thiserror::Error)]
pub enum BackgroundSyncError {
    /// Invalid scheduling configuration.
    #[error("background configuration failed: {0}")]
    Protocol(&'static str),
    /// The background service stopped unexpectedly.
    #[error("background service failed: {0}")]
    Network(&'static str),
}

fn spawn_core_worker<T: Send + 'static>(
    operation: impl FnOnce() -> T + Send + 'static,
) -> JoinHandle<T> {
    #[cfg(feature = "iroh-p2p")]
    {
        crate::sync::p2p::spawn_core_worker(operation)
    }
    #[cfg(not(feature = "iroh-p2p"))]
    {
        let audit = cipherfs::core::audit::CapturedAuditContext::capture();
        tokio::task::spawn_blocking(move || audit.run(operation))
    }
}

/// Connection and scheduling choices for one background service.
#[derive(Clone)]
pub struct BackgroundSyncOptions {
    /// Local maintenance switches; the default keeps the production store core-only.
    pub maintenance: StoreMaintenanceOptions,
    /// Apply daemon maintenance defaults, independent of application request identity.
    pub audit_daemon: bool,
    /// Relay configuration used by the listening P2P node.
    #[cfg(feature = "iroh-p2p")]
    pub relay: RelayConfig,
    /// Zero selects an available local UDP port.
    #[cfg(feature = "iroh-p2p")]
    pub bind_port: u16,
    /// Every configured peer gets an independent synchronization task.
    #[cfg(feature = "iroh-p2p")]
    pub peers: Vec<NodeAddr>,
    /// Every store gets an independent synchronization task and serves as
    /// a content source.
    pub stores: Vec<StoreTarget>,
    /// Catch changes made outside an application that calls `notify_change`.
    pub poll_interval: Duration,
    /// Initial delay after a failed exchange.
    pub retry_min_interval: Duration,
    /// Maximum exponential retry delay for a failed peer or store.
    pub retry_max_interval: Duration,
}

impl std::fmt::Debug for BackgroundSyncOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("BackgroundSyncOptions");
        #[cfg(feature = "iroh-p2p")]
        debug
            .field("relay", &self.relay)
            .field("bind_port", &self.bind_port)
            .field("peer_count", &self.peers.len());
        debug
            .field("maintenance", &self.maintenance)
            .field("stores", &self.stores)
            .field("poll_interval", &self.poll_interval)
            .field("retry_min_interval", &self.retry_min_interval)
            .field("retry_max_interval", &self.retry_max_interval)
            .finish()
    }
}

impl BackgroundSyncOptions {
    /// Daemon audit generation and publication must be enabled together. The
    /// embedded production defaults remain unchanged for non-daemon callers.
    pub fn with_daemon_audit(mut self, enabled: bool) -> Self {
        self.audit_daemon = enabled;
        if enabled {
            self.maintenance.audit_publication_enabled = true;
        }
        self
    }
}

impl Default for BackgroundSyncOptions {
    fn default() -> Self {
        Self {
            maintenance: StoreMaintenanceOptions::default(),
            audit_daemon: false,
            #[cfg(feature = "iroh-p2p")]
            relay: RelayConfig::default_relay(),
            #[cfg(feature = "iroh-p2p")]
            bind_port: 0,
            #[cfg(feature = "iroh-p2p")]
            peers: Vec::new(),
            stores: Vec::new(),
            poll_interval: Duration::from_secs(5),
            retry_min_interval: Duration::from_secs(1),
            retry_max_interval: Duration::from_secs(60),
        }
    }
}

impl BackgroundSyncOptions {
    /// Reject a busy loop or an interval that cannot be represented by a timer.
    pub fn validate(&self) -> Result<(), BackgroundSyncError> {
        self.maintenance
            .validate()
            .map_err(|_| BackgroundSyncError::Protocol("unsupported maintenance settings"))?;
        if self.poll_interval.is_zero()
            || self.retry_min_interval.is_zero()
            || self.retry_max_interval < self.retry_min_interval
        {
            return Err(BackgroundSyncError::Protocol(
                "background intervals must be positive and retry bounds ordered",
            ));
        }
        let now = Instant::now();
        if [
            self.poll_interval,
            self.retry_min_interval,
            self.retry_max_interval,
        ]
        .into_iter()
        .any(|interval| now.checked_add(interval).is_none())
        {
            return Err(BackgroundSyncError::Protocol(
                "background interval exceeds the timer range",
            ));
        }
        Ok(())
    }
}

/// A safe error category, with no provider message, address, path or key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundSyncErrorKind {
    /// The peer is not a member of this vault.
    Authentication,
    /// The peer, transport or required remote content is unavailable.
    Unavailable,
    /// Authentication or content integrity checks failed.
    Corrupted,
    /// A current member authenticated a wire format requiring a client upgrade.
    UpgradeRequired,
    /// Protocol framing or configuration is invalid.
    InvalidData,
    /// Local storage, encryption or persistence failed.
    LocalStorage,
    /// macOS denied filesystem access; authorization and an explicit reopen are required.
    AuthorizationRequired,
    /// The supplied Vault is locked or closed.
    Locked,
    /// A concurrent local or committed-head change requires another attempt.
    Conflict,
    /// An operation was explicitly aborted.
    Stopped,
}

impl BackgroundSyncErrorKind {
    /// A safe message for synchronization status displays.
    pub fn status_message(self) -> String {
        match self {
            Self::UpgradeRequired => "Upgrade all devices to resume synchronization".into(),
            other => format!("{other:?}"),
        }
    }
}

/// Status of the currently configured route for one peer identity.
#[cfg(feature = "iroh-p2p")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackgroundPeerStatus {
    /// Stable authenticated peer identity, without routing addresses.
    pub node_id: NodeId,
    /// Completed successful exchanges, including exchanges with no new changes.
    pub successful_sync_count: u64,
    /// Whether this peer currently has an exchange in progress.
    pub is_syncing: bool,
    /// Cleared when the next exchange succeeds.
    pub last_error: Option<BackgroundSyncErrorKind>,
}

/// Status of one configured store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackgroundStoreStatus {
    /// The store's label.
    pub name: String,
    /// Completed successful exchanges.
    pub successful_sync_count: u64,
    /// Time of the most recent completed exchange.
    pub last_sync_epoch_s: Option<u64>,
    /// Whether an exchange is in progress.
    pub is_syncing: bool,
    /// Segments the latest exchange could not relay because their content
    /// is not held here (a partial device) or not available.
    pub waiting_for_content_segments: u64,
    /// First fixed dependency reason from the latest completed pass.
    pub content_blocker: Option<crate::sync::engine::ContentConfirmationBlocker>,
    pub store_index_frontier: Vec<(String, u64)>,
    pub store_content_frontier: Vec<(String, u64)>,
    /// Confirmation levels for the bounded pack page checked by the last exchange.
    pub content_confirmation: crate::sync::engine::ContentConfirmationProgress,
    /// Written-but-unconfirmed uploads as of the latest completed exchange.
    pub upload_backlog: crate::sync::UploadBacklogSummary,
    /// None until a round has completed; publication is independent of content.
    pub audit: Option<crate::sync::audit::AuditPublishReport>,
    /// Cleared when the next exchange succeeds.
    pub last_error: Option<BackgroundSyncErrorKind>,
}

/// Observed activity and safe failure category of the content worker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackgroundContentStatus {
    /// Whether a fetch round currently owns a blocking core worker.
    pub is_fetching: bool,
    /// Cleared when a fetch round succeeds.
    pub last_error: Option<BackgroundSyncErrorKind>,
}

#[cfg(feature = "iroh-p2p")]
struct PeerTask {
    task: Option<JoinHandle<()>>,
    status: Arc<Mutex<BackgroundPeerStatus>>,
}

/// Coalesces requests for a content fetch and budget-maintenance round.
#[derive(Clone)]
struct ContentWake {
    wake: watch::Sender<u64>,
}

impl ContentWake {
    fn after_exchange(&self) {
        // Publishing content to another holder can remove eviction protection
        // even when no index segment was applied and the fetch queue is empty.
        self.wake();
    }

    fn wake(&self) {
        self.wake
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
}

/// Automatic index/content synchronization with configured stores and peers.
/// A listening P2P node is also owned when the iroh-p2p feature is enabled.
///
/// A failed peer never stops another peer's loop. Changes coalesce while an
/// exchange is running. After a failure, changes cannot bypass retry backoff.
/// This owner shuts down transport and tasks, but never closes the supplied Vault.
pub struct BackgroundSync {
    #[cfg(feature = "iroh-p2p")]
    node: Mutex<Option<Arc<P2pSyncNode>>>,
    #[cfg(feature = "iroh-p2p")]
    node_id: NodeId,
    options: BackgroundSyncOptions,
    #[cfg(feature = "iroh-p2p")]
    peer_tasks: Mutex<BTreeMap<NodeId, PeerTask>>,
    #[cfg(feature = "iroh-p2p")]
    retired_peer_tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Store loops and the content task; joined, never aborted, so their
    /// blocking workers release the vault before shutdown completes.
    owned_tasks: Mutex<Vec<JoinHandle<()>>>,
    stores: Vec<Arc<dyn crate::sync::ObjectStore>>,
    store_status: Vec<Arc<Mutex<BackgroundStoreStatus>>>,
    content_status: Arc<Mutex<BackgroundContentStatus>>,
    content: ContentWake,
    content_activity: Mutex<Option<ContentActivitySubscription>>,
    content_cancel: Arc<AtomicBool>,
    changes: watch::Sender<u64>,
    stop: watch::Sender<bool>,
    shutdown_started: AtomicBool,
    shutdown_result: watch::Sender<Option<bool>>,
    runtime: tokio::runtime::Handle,
}

impl BackgroundSync {
    /// Immediately start independent store/content loops and, when enabled, bind
    /// a P2P node and start the configured peer loops. Every store and peer
    /// exchange uses the same trusted local aggregate Core policy.
    pub async fn start(
        vault: Arc<Vault>,
        mut options: BackgroundSyncOptions,
        artifact_limits: LogicalArtifactLimits,
    ) -> Result<Self, BackgroundSyncError> {
        options.validate()?;
        #[cfg(feature = "iroh-p2p")]
        let initial_peers = std::mem::take(&mut options.peers);
        let stores = std::mem::take(&mut options.stores)
            .into_iter()
            .map(|mut target| {
                if let Some(owned) = target.store.scoped_transport() {
                    target.store = owned;
                }
                target
            })
            .collect::<Vec<_>>();
        #[cfg(feature = "iroh-p2p")]
        let node = Arc::new(
            P2pSyncNode::bind_with_audit(
                vault.clone(),
                options.relay.clone(),
                options.bind_port,
                artifact_limits,
                options.audit_daemon,
            )
            .await?,
        );
        #[cfg(feature = "iroh-p2p")]
        if initial_peers
            .iter()
            .any(|peer| peer.node_id == node.node_id())
        {
            node.shutdown().await?;
            return Err(BackgroundSyncError::Protocol(
                "a background peer cannot be this node",
            ));
        }
        let (changes, _) = watch::channel(0);
        let (stop, _) = watch::channel(false);
        let (shutdown_result, _) = watch::channel(None);
        let (wake, _) = watch::channel(0);
        let content = ContentWake { wake };
        let content_wake = content.clone();
        let content_activity = vault
            .subscribe_content_activity(move || content_wake.wake())
            .map_err(|_| BackgroundSyncError::Network("cannot observe vault content activity"))?;
        let store_status = stores
            .iter()
            .map(|target| {
                Arc::new(Mutex::new(BackgroundStoreStatus {
                    name: target.name.clone(),
                    successful_sync_count: 0,
                    last_sync_epoch_s: None,
                    is_syncing: false,
                    waiting_for_content_segments: 0,
                    content_blocker: None,
                    store_index_frontier: Vec::new(),
                    store_content_frontier: Vec::new(),
                    content_confirmation: Default::default(),
                    upload_backlog: crate::sync::UploadBacklogSummary::default(),
                    audit: None,
                    last_error: None,
                }))
            })
            .collect::<Vec<_>>();
        let service = Self {
            #[cfg(feature = "iroh-p2p")]
            node_id: node.node_id(),
            #[cfg(feature = "iroh-p2p")]
            node: Mutex::new(Some(node)),
            options,
            #[cfg(feature = "iroh-p2p")]
            peer_tasks: Mutex::new(BTreeMap::new()),
            #[cfg(feature = "iroh-p2p")]
            retired_peer_tasks: Mutex::new(Vec::new()),
            owned_tasks: Mutex::new(Vec::new()),
            stores: stores.iter().map(|target| target.store.clone()).collect(),
            store_status,
            content_status: Arc::new(Mutex::new(BackgroundContentStatus::default())),
            content,
            content_activity: Mutex::new(Some(content_activity)),
            content_cancel: Arc::new(AtomicBool::new(false)),
            changes,
            stop,
            shutdown_started: AtomicBool::new(false),
            shutdown_result,
            runtime: tokio::runtime::Handle::current(),
        };
        #[cfg(feature = "iroh-p2p")]
        {
            // A peer that pushed segments here prompts this node to pass them on.
            let mut notifications = service
                .node()
                .ok_or(BackgroundSyncError::Network("background node is stopped"))?
                .notifications();
            let changes = service.changes.clone();
            let mut stop = service.stop.subscribe();
            drop(service.runtime.spawn(cipherfs::core::audit::AuditContext::background(service.options.audit_daemon).scope(async move {
                loop {
                    tokio::select! {
                        _ = stopped(&mut stop) => break,
                        changed = notifications.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            changes.send_modify(|revision| *revision = revision.wrapping_add(1));
                        }
                    }
                }
            })));
        }
        {
            let mut owned = service.owned();
            if service
                .options
                .maintenance
                .recovery_notice_management_enabled
            {
                owned.push(
                    service.runtime.spawn(
                        cipherfs::core::audit::AuditContext::background(
                            service.options.audit_daemon,
                        )
                        .scope(recovery_notice_loop(
                            vault.clone(),
                            service.changes.clone(),
                            service.stop.subscribe(),
                            service.options.poll_interval,
                        )),
                    ),
                );
            }
            owned.push(
                service.runtime.spawn(
                    cipherfs::core::audit::AuditContext::background(service.options.audit_daemon)
                        .scope(content_loop(
                            vault.clone(),
                            service.content.clone(),
                            service.changes.clone(),
                            service.content_cancel.clone(),
                            service.content_status.clone(),
                            service.stop.subscribe(),
                        )),
                ),
            );
            for (target, status) in stores.into_iter().zip(service.store_status.iter()) {
                let source =
                    crate::sync::register_store_content_source(&vault, target.store.clone());
                if let Err(_error) = source {
                    tracing::warn!(
                        error_code = "store_content_unavailable",
                        "Cannot read content from a configured store"
                    );
                }
                owned.push(
                    service.runtime.spawn(
                        cipherfs::core::audit::AuditContext::background(
                            service.options.audit_daemon,
                        )
                        .scope(store_loop(
                            vault.clone(),
                            target,
                            status.clone(),
                            service.content.clone(),
                            service.changes.subscribe(),
                            service.stop.subscribe(),
                            service.options.poll_interval,
                            service.options.retry_min_interval,
                            service.options.retry_max_interval,
                            artifact_limits,
                            service.options.maintenance,
                        )),
                    ),
                );
            }
        }
        #[cfg(feature = "iroh-p2p")]
        for peer in initial_peers {
            service.add_peer(peer).await?;
        }
        Ok(service)
    }

    /// Status of every configured store, in configuration order.
    pub fn store_status(&self) -> Vec<BackgroundStoreStatus> {
        self.store_status
            .iter()
            .map(|status| store_status_lock(status).clone())
            .collect()
    }

    /// Snapshot of the content worker's observed activity.
    pub fn content_status(&self) -> BackgroundContentStatus {
        self.content_status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    #[cfg(all(test, feature = "fuse", feature = "iroh-p2p"))]
    pub(crate) fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Ask the content task to run now, such as after a role or pin change.
    pub fn wake_content(&self) {
        self.content.wake();
    }

    fn owned(&self) -> MutexGuard<'_, Vec<JoinHandle<()>>> {
        self.owned_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Return the address applications can advertise to other background nodes.
    #[cfg(feature = "iroh-p2p")]
    pub async fn node_addr(&self) -> Result<NodeAddr, P2pSyncError> {
        self.node()
            .ok_or(BackgroundSyncError::Network(
                "background synchronization is stopped",
            ))?
            .node_addr()
            .await
    }

    /// Synchronize a new peer immediately. The same NodeId replaces its route.
    #[cfg(feature = "iroh-p2p")]
    pub async fn add_peer(&self, peer: NodeAddr) -> Result<(), BackgroundSyncError> {
        if peer.node_id == self.node_id {
            return Err(BackgroundSyncError::Protocol(
                "a background peer cannot be this node",
            ));
        }
        let mut peers = self.tasks();
        if self.shutdown_started.load(Ordering::Acquire) {
            return Err(BackgroundSyncError::Network(
                "background synchronization is stopped",
            ));
        }
        let mut initial_status = BackgroundPeerStatus {
            node_id: peer.node_id,
            successful_sync_count: 0,
            is_syncing: false,
            last_error: None,
        };
        if let Some(mut old) = peers.remove(&peer.node_id) {
            if let Some(task) = old.task.take() {
                task.abort();
                let mut retired = self
                    .retired_peer_tasks
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                retired.retain(|task| !task.is_finished());
                // Abort requests cancellation; joining also releases the old
                // async future's node Arc before shutdown signals completion.
                retired.push(task);
            }
            initial_status = status_lock(&old.status).clone();
            initial_status.is_syncing = false;
        }
        // A replacement gets separate state. A cancelled old task can never
        // overwrite the status of its new route, even if a worker finishes late.
        let status = Arc::new(Mutex::new(initial_status));
        let task = self.runtime.spawn(
            cipherfs::core::audit::AuditContext::background(self.options.audit_daemon).scope(
                peer_loop(
                    self.node().ok_or(BackgroundSyncError::Network(
                        "background synchronization is stopped",
                    ))?,
                    peer.clone(),
                    status.clone(),
                    self.content.clone(),
                    self.changes.subscribe(),
                    self.stop.subscribe(),
                    self.options.poll_interval,
                    self.options.retry_min_interval,
                    self.options.retry_max_interval,
                ),
            ),
        );
        peers.insert(
            peer.node_id,
            PeerTask {
                task: Some(task),
                status,
            },
        );
        Ok(())
    }

    /// Stop synchronizing with a configured peer. Returns whether it was configured.
    /// The listening node keeps serving this peer's incoming requests.
    #[cfg(feature = "iroh-p2p")]
    pub fn remove_peer(&self, node_id: NodeId) -> bool {
        let Some(mut old) = self.tasks().remove(&node_id) else {
            return false;
        };
        if let Some(task) = old.task.take() {
            task.abort();
            let mut retired = self
                .retired_peer_tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            retired.retain(|task| !task.is_finished());
            retired.push(task);
        }
        true
    }

    /// Connect a member as a content source before its first background exchange.
    #[cfg(feature = "iroh-p2p")]
    pub async fn connect_content_peer(&self, peer: NodeAddr) -> Result<(), P2pSyncError> {
        if self.shutdown_started.load(Ordering::Acquire) {
            return Err(BackgroundSyncError::Network(
                "background synchronization is stopped",
            ));
        }
        self.node()
            .ok_or(BackgroundSyncError::Network(
                "background synchronization is stopped",
            ))?
            .connect_content_peer(peer)
            .await
    }

    /// Run one exchange with any peer through this node and wait for its result.
    #[cfg(feature = "iroh-p2p")]
    pub async fn synchronize(&self, peer: NodeAddr) -> Result<P2pSyncReport, P2pSyncError> {
        if self.shutdown_started.load(Ordering::Acquire) {
            return Err(BackgroundSyncError::Network(
                "background synchronization is stopped",
            ));
        }
        let report = self
            .node()
            .ok_or(BackgroundSyncError::Network(
                "background synchronization is stopped",
            ))?
            .synchronize_and_wait(peer)
            .await?;
        self.content.after_exchange();
        Ok(report)
    }

    /// This node's stable authenticated identity.
    #[cfg(feature = "iroh-p2p")]
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Request prompt synchronization after a durable local commit, without waiting.
    pub fn notify_change(&self) {
        if !self.shutdown_started.load(Ordering::Acquire) {
            self.changes.send_modify(|revision| {
                *revision = revision.wrapping_add(1);
            });
        }
    }

    /// Return a stable identity-ordered snapshot of all configured peer statuses.
    #[cfg(feature = "iroh-p2p")]
    pub async fn status(&self) -> Vec<BackgroundPeerStatus> {
        self.tasks()
            .values()
            .map(|peer| status_lock(&peer.status).clone())
            .collect()
    }

    /// Stop all store/content workers, peers and the listening node. Cancellation
    /// of this waiter does not cancel cleanup: the cleanup task owns its node and aborted peer tasks.
    /// Request cancellation immediately; use shutdown to await the owned drain.
    pub fn cancel_pending(&self) {
        self.begin_shutdown();
    }

    pub async fn shutdown(&self) -> Result<(), BackgroundSyncError> {
        self.begin_shutdown();
        let mut completed = self.shutdown_result.subscribe();
        loop {
            let result = *completed.borrow_and_update();
            match result {
                Some(true) => return Ok(()),
                Some(false) => {
                    return Err(BackgroundSyncError::Network(
                        "background synchronization shutdown failed",
                    ));
                }
                None => {}
            }
            completed.changed().await.map_err(|_| {
                BackgroundSyncError::Network("background shutdown completion channel closed")
            })?;
        }
    }

    #[cfg(feature = "iroh-p2p")]
    fn node(&self) -> Option<Arc<P2pSyncNode>> {
        self.node
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    #[cfg(feature = "iroh-p2p")]
    fn tasks(&self) -> MutexGuard<'_, BTreeMap<NodeId, PeerTask>> {
        self.peer_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn begin_shutdown(&self) {
        if self.shutdown_started.swap(true, Ordering::AcqRel) {
            return;
        }
        self.content_activity
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        self.stop.send_replace(true);
        self.content_cancel.store(true, Ordering::Release);
        for store in &self.stores {
            store.cancel_pending();
        }
        let owned: Vec<JoinHandle<()>> = self.owned().drain(..).collect();
        #[cfg(feature = "iroh-p2p")]
        let tasks = {
            let mut peers = self.tasks();
            let mut tasks = peers
                .values_mut()
                .filter_map(|peer| {
                    status_lock(&peer.status).is_syncing = false;
                    let task = peer.task.take()?;
                    task.abort();
                    Some(task)
                })
                .collect::<Vec<_>>();
            tasks.extend(
                self.retired_peer_tasks
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .drain(..),
            );
            tasks
        };
        #[cfg(feature = "iroh-p2p")]
        let node = self
            .node
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let completion = self.shutdown_result.clone();
        // Detach this owned cleanup task so a cancelled waiter cannot abort it.
        drop(self.runtime.spawn(
            cipherfs::core::audit::AuditContext::background(self.options.audit_daemon).scope(
                async move {
                    #[cfg(feature = "iroh-p2p")]
                    for task in tasks {
                        let _ = task.await;
                    }
                    #[cfg(feature = "iroh-p2p")]
                    let succeeded = match node {
                        Some(node) => {
                            let succeeded = node.shutdown().await.is_ok();
                            drop(node);
                            succeeded
                        }
                        None => true,
                    };
                    #[cfg(not(feature = "iroh-p2p"))]
                    let succeeded = true;
                    for task in owned {
                        let _ = task.await;
                    }
                    // Completion follows release of every owned task and node Vault handle.
                    completion.send_replace(Some(succeeded));
                },
            ),
        ));
    }
}

impl Drop for BackgroundSync {
    fn drop(&mut self) {
        self.begin_shutdown();
    }
}

#[cfg(feature = "iroh-p2p")]
fn status_lock(status: &Mutex<BackgroundPeerStatus>) -> MutexGuard<'_, BackgroundPeerStatus> {
    status
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    loop {
        let stopping = *stop.borrow_and_update();
        if stopping || stop.changed().await.is_err() {
            return;
        }
    }
}

fn store_status_lock(
    status: &Mutex<BackgroundStoreStatus>,
) -> MutexGuard<'_, BackgroundStoreStatus> {
    status
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// Run even with no stores or peers. A held activation is pending work, so
// unattended acceptance must not depend on a successful exchange round.
async fn recovery_notice_loop(
    vault: Arc<Vault>,
    changes: watch::Sender<u64>,
    mut stop: watch::Receiver<bool>,
    poll_interval: Duration,
) {
    let mut notifications = changes.subscribe();
    loop {
        if *stop.borrow() {
            break;
        }
        notifications.borrow_and_update();
        let worker_vault = vault.clone();
        match spawn_core_worker(move || worker_vault.maintain_recovery_claims()).await {
            Ok(Ok(true)) => {
                changes.send_modify(|revision| *revision = revision.wrapping_add(1));
            }
            Ok(Ok(false)) => {}
            Ok(Err(_)) | Err(_) => tracing::warn!(
                error_code = "recovery_notice_maintenance_failed",
                "Recovery notice maintenance failed"
            ),
        }
        tokio::select! {
            _ = stopped(&mut stop) => break,
            _ = tokio::time::sleep(poll_interval) => {},
            changed = notifications.changed() => { if changed.is_err() { break; } },
        }
    }
}

/// Fetch content whenever woken; runs on a core worker so peer reads may
/// block. Cancellation stops it between batches.
async fn content_loop(
    vault: Arc<Vault>,
    content: ContentWake,
    changes: watch::Sender<u64>,
    cancel: Arc<AtomicBool>,
    status: Arc<Mutex<BackgroundContentStatus>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut wake = content.wake.subscribe();
    loop {
        if *stop.borrow() {
            break;
        }
        let _revision = *wake.borrow_and_update();
        status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_fetching = true;
        let worker_vault = vault.clone();
        let options = ContentFetchOptions {
            cancel: Some(cancel.clone()),
            ..ContentFetchOptions::default()
        };
        let result =
            spawn_core_worker(move || worker_vault.fetch_missing_content_with(&options)).await;
        {
            let mut status = status
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            status.is_fetching = false;
            status.last_error = match &result {
                Ok(Ok(report)) if report.is_complete() => None,
                Ok(Ok(_)) => Some(BackgroundSyncErrorKind::Unavailable),
                Ok(Err(error)) => Some(core_error_kind(error)),
                Err(_) => Some(BackgroundSyncErrorKind::Stopped),
            };
        }
        match result {
            Ok(Ok(report)) => {
                if report.fetched_units > 0 || report.evicted_bytes > 0 {
                    // Let the exchange loops publish the new content position.
                    changes.send_modify(|revision| *revision = revision.wrapping_add(1));
                }
            }
            Ok(Err(_error)) => {
                tracing::debug!(
                    error_code = "content_fetch_failed",
                    "Content fetch round failed"
                );
            }
            Err(_) => break,
        }
        tokio::select! {
            biased;
            _ = stopped(&mut stop) => break,
            changed = wake.changed() => {
                if changed.is_err() {
                    break;
                }
            }
        }
    }
}

/// Exchange with one store until stopped. A round is never cancelled
/// mid-way: the blocking engine owns vault state until it returns.
#[allow(clippy::too_many_arguments)]
async fn store_loop(
    vault: Arc<Vault>,
    target: StoreTarget,
    status: Arc<Mutex<BackgroundStoreStatus>>,
    content: ContentWake,
    mut changes: watch::Receiver<u64>,
    mut stop: watch::Receiver<bool>,
    poll_interval: Duration,
    retry_min_interval: Duration,
    retry_max_interval: Duration,
    artifact_limits: LogicalArtifactLimits,
    maintenance: StoreMaintenanceOptions,
) {
    let mut retry_interval = retry_min_interval;
    loop {
        if *stop.borrow() {
            break;
        }
        let _revision = *changes.borrow_and_update();
        store_status_lock(&status).is_syncing = true;
        let worker_vault = vault.clone();
        let store = target.store.clone();
        let creation_layout = target.creation_layout;
        let result = spawn_core_worker(move || {
            VaultSyncEngine::new(&worker_vault, store.as_ref())
                .with_creation_layout(creation_layout)
                .with_maintenance_options(maintenance)
                .with_remote_pack_barrier(false)
                .with_logical_artifact_limits(artifact_limits)
                .synchronize_maintenance_poll()
        })
        .await;
        let credentials_cancelled = matches!(
            &result,
            Ok(Err(SyncEngineError::Transport(
                ObjectStoreError::Credential(crate::sync::credentials::CredentialError::Cancelled,)
            )))
        );
        let authorization_denied = matches!(
            &result,
            Ok(Err(SyncEngineError::Transport(
                ObjectStoreError::AuthorizationRequired { .. }
            )))
        );
        // More local content waits for the next round: an exhausted upload
        // budget, or packs this round sealed for waiting confirmation.
        let budget_exhausted = matches!(&result, Ok(Ok(report))
            if report.content_budget_exhausted || report.sealed_packs_waiting);
        let succeeded = {
            let mut state = store_status_lock(&status);
            state.is_syncing = false;
            match result {
                Ok(Ok(report)) => {
                    state.successful_sync_count = state.successful_sync_count.saturating_add(1);
                    state.last_sync_epoch_s = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .map(|time| time.as_secs());
                    state.waiting_for_content_segments = report.waiting_for_content_segments;
                    state.content_blocker = report.content_blocker.clone();
                    state.store_index_frontier = report
                        .store_index_frontier
                        .iter()
                        .map(|(device, seq)| (device.to_string(), *seq))
                        .collect();
                    state.store_content_frontier = report
                        .store_content_frontier
                        .iter()
                        .map(|(device, seq)| (device.to_string(), *seq))
                        .collect();
                    state.content_confirmation = report.content_confirmation;
                    state.upload_backlog = report.upload_backlog;
                    state.audit = Some(report.audit.clone());
                    if report.audit.failed {
                        tracing::warn!(
                            error_code = "audit_publication_pending",
                            "Store exchange completed with an audit publication failure"
                        );
                    }
                    state.last_error = None;
                    content.after_exchange();
                    true
                }
                Ok(Err(error)) => {
                    let kind = engine_error_kind(&error);
                    // Without this a failing store stays invisible outside the status API.
                    tracing::warn!(
                        store = %target.name,
                        error_kind = ?kind,
                        error = %error,
                        "Background store synchronization failed"
                    );
                    state.last_error = Some(kind);
                    false
                }
                Err(_) => {
                    state.last_error = Some(BackgroundSyncErrorKind::Stopped);
                    false
                }
            }
        };
        if credentials_cancelled || authorization_denied {
            break;
        }
        if succeeded && budget_exhausted {
            // A backlog drains at disk speed; the budget bounds each round only.
            retry_interval = retry_min_interval;
            tokio::task::yield_now().await;
            continue;
        }
        if succeeded {
            retry_interval = retry_min_interval;
            let next_poll = vault
                .remote_pack_flush_delay_ms()
                .ok()
                .flatten()
                .map_or(poll_interval, |delay| {
                    poll_interval.min(Duration::from_millis(delay))
                });
            tokio::select! {
                biased;
                _ = stopped(&mut stop) => break,
                _ = changes.changed() => {},
                _ = tokio::time::sleep(next_poll) => {},
            }
        } else {
            tokio::select! {
                biased;
                _ = stopped(&mut stop) => break,
                _ = tokio::time::sleep(retry_interval) => {},
            }
            retry_interval = retry_interval.saturating_mul(2).min(retry_max_interval);
        }
    }
    store_status_lock(&status).is_syncing = false;
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "iroh-p2p")]
async fn peer_loop(
    node: Arc<P2pSyncNode>,
    peer: NodeAddr,
    status: Arc<Mutex<BackgroundPeerStatus>>,
    content: ContentWake,
    mut changes: watch::Receiver<u64>,
    mut stop: watch::Receiver<bool>,
    poll_interval: Duration,
    retry_min_interval: Duration,
    retry_max_interval: Duration,
) {
    let mut retry_interval = retry_min_interval;
    loop {
        if *stop.borrow() {
            break;
        }
        // A notification received during this exchange remains unread and can
        // immediately start another exchange after successful completion.
        let _revision = *changes.borrow_and_update();
        status_lock(&status).is_syncing = true;
        let result = tokio::select! {
            biased;
            _ = stopped(&mut stop) => break,
            result = node.synchronize(peer.clone()) => result,
        };
        let succeeded = result.is_ok();
        {
            let mut state = status_lock(&status);
            state.is_syncing = false;
            match result {
                Ok(_) => {
                    state.successful_sync_count = state.successful_sync_count.saturating_add(1);
                    state.last_error = None;
                    content.after_exchange();
                }
                Err(error) => state.last_error = Some(error_kind(&error)),
            }
        }
        if succeeded {
            retry_interval = retry_min_interval;
            tokio::select! {
                biased;
                _ = stopped(&mut stop) => break,
                _ = changes.changed() => {},
                _ = tokio::time::sleep(poll_interval) => {},
            }
        } else {
            // Continuous writes to an offline peer cannot make retries spin.
            // The next attempt still exports every change accumulated meanwhile.
            tokio::select! {
                biased;
                _ = stopped(&mut stop) => break,
                _ = tokio::time::sleep(retry_interval) => {},
            }
            retry_interval = retry_interval.saturating_mul(2).min(retry_max_interval);
        }
    }
    status_lock(&status).is_syncing = false;
}

#[cfg(feature = "iroh-p2p")]
fn error_kind(error: &P2pSyncError) -> BackgroundSyncErrorKind {
    match error {
        P2pSyncError::Authentication => BackgroundSyncErrorKind::Authentication,
        BackgroundSyncError::Network(_) => BackgroundSyncErrorKind::Unavailable,
        BackgroundSyncError::Protocol(_) => BackgroundSyncErrorKind::InvalidData,
        P2pSyncError::Core(error) => core_error_kind(error),
        P2pSyncError::Store(error) => object_store_error_kind(error),
        P2pSyncError::Engine(error) => engine_error_kind(error),
    }
}

fn engine_error_kind(error: &SyncEngineError) -> BackgroundSyncErrorKind {
    match error {
        SyncEngineError::Core(error) => core_error_kind(error),
        SyncEngineError::Transport(error) => object_store_error_kind(error),
        SyncEngineError::ForeignStore => BackgroundSyncErrorKind::InvalidData,
    }
}

/// Stable store error classification shared with frontend setup summaries.
pub fn object_store_error_kind(error: &ObjectStoreError) -> BackgroundSyncErrorKind {
    match error {
        ObjectStoreError::Credential(crate::sync::credentials::CredentialError::Invalid)
        | ObjectStoreError::HttpStatus {
            status_code: 401 | 403,
        } => BackgroundSyncErrorKind::Authentication,
        ObjectStoreError::Credential(crate::sync::credentials::CredentialError::Cancelled) => {
            BackgroundSyncErrorKind::Stopped
        }
        ObjectStoreError::Credential(
            crate::sync::credentials::CredentialError::Missing
            | crate::sync::credentials::CredentialError::Unavailable
            | crate::sync::credentials::CredentialError::Expired,
        ) => BackgroundSyncErrorKind::Unavailable,
        ObjectStoreError::Transport(_) | ObjectStoreError::HttpStatus { .. } => {
            BackgroundSyncErrorKind::Unavailable
        }
        ObjectStoreError::Integrity => BackgroundSyncErrorKind::Corrupted,
        ObjectStoreError::ContentUnavailable => BackgroundSyncErrorKind::Unavailable,
        ObjectStoreError::AuthorizationRequired { .. } => {
            BackgroundSyncErrorKind::AuthorizationRequired
        }
        ObjectStoreError::Io(_) | ObjectStoreError::VolumeCapacity { .. } => {
            BackgroundSyncErrorKind::LocalStorage
        }
        ObjectStoreError::Unsupported(_)
        | ObjectStoreError::InvalidConfiguration(_)
        | ObjectStoreError::InvalidNamespace(_)
        | ObjectStoreError::ObjectTooLarge { .. } => BackgroundSyncErrorKind::InvalidData,
    }
}

fn core_error_kind(error: &Error) -> BackgroundSyncErrorKind {
    match error {
        Error::InvalidPassword => BackgroundSyncErrorKind::Authentication,
        Error::NetworkError(_) | Error::Timeout(_) | Error::ContentUnavailable => {
            BackgroundSyncErrorKind::Unavailable
        }
        Error::Corrupted(_) | Error::DecryptionError(_) | Error::ChecksumMismatch { .. } => {
            BackgroundSyncErrorKind::Corrupted
        }
        Error::Locked(_) | Error::Owned(_) | Error::Sealed => BackgroundSyncErrorKind::Locked,
        Error::Aborted => BackgroundSyncErrorKind::Stopped,
        Error::ConflictError(_) => BackgroundSyncErrorKind::Conflict,
        Error::UnsupportedFormat { .. } | Error::UnsupportedContentScheme(_) => {
            BackgroundSyncErrorKind::UpgradeRequired
        }
        Error::InvalidConfig(_)
        | Error::InvalidPath(_)
        | Error::Unsupported(_)
        | Error::NotFound(_)
        | Error::ContentExpired
        | Error::AlreadyExists(_)
        | Error::VersionNotFound(_)
        | Error::IsDirectory
        | Error::NotDirectory
        | Error::DirectoryNotEmpty
        | Error::OriginalContributionTooLarge { .. }
        | Error::BudgetExceeded(_) => BackgroundSyncErrorKind::InvalidData,
        Error::StorageFull
        | Error::Io(_)
        | Error::DatabaseError(_)
        | Error::EncryptionError(_)
        | Error::KeyDerivationError(_)
        | Error::ChunkingError(_)
        | Error::PermissionDenied(_)
        | Error::AuditUnavailable(_)
        | Error::Other(_) => BackgroundSyncErrorKind::LocalStorage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn daemon_background_publishes_audit_after_business_writes_stop()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let vault = Arc::new(Vault::create(root.path().join("vault"), "test-only")?);
        cipherfs::core::audit::AuditContext::background(true)
            .run(|| vault.write_file("fixture", b"audit fixture"))?;
        vault.flush_audit()?;
        assert!(vault.audit_status()?.spool_length_bytes > 0);
        std::fs::create_dir(root.path().join("store"))?;
        let store = Arc::new(crate::sync::DirectoryObjectStore::open(
            root.path().join("store"),
            Default::default(),
        )?);
        let options = BackgroundSyncOptions {
            stores: vec![StoreTarget {
                creation_layout: None,
                name: "fixture".into(),
                store,
            }],
            poll_interval: Duration::from_millis(50),
            ..Default::default()
        }
        .with_daemon_audit(true);
        let background = BackgroundSync::start(vault.clone(), options, Default::default()).await?;
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let status = background.store_status();
                if status.iter().any(|s| {
                    s.audit
                        .as_ref()
                        .is_some_and(|a| a.acknowledged_segments_count > 0 && !a.failed)
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        background.shutdown().await?;
        result?;
        assert!(vault.audit_status()?.last_published_segment_sequence > 0);
        assert!(root.path().join("store/a").is_dir());
        fn collect(path: &std::path::Path, out: &mut Vec<Vec<u8>>) -> std::io::Result<()> {
            for entry in std::fs::read_dir(path)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    collect(&entry.path(), out)?;
                } else {
                    out.push(std::fs::read(entry.path())?);
                }
            }
            Ok(())
        }
        let mut objects = Vec::new();
        collect(&root.path().join("store/a"), &mut objects)?;
        objects.extend(
            vault
                .local_audit_query_objects()?
                .into_iter()
                .map(|(_, bytes)| bytes),
        );
        let mut starts = std::collections::HashSet::new();
        for bytes in objects {
            for event in vault.decode_audit_segment(&bytes)?.events {
                if event.actor.identity_source
                    == cipherfs::core::audit::AuditIdentitySource::SystemTask
                    && event.operation == cipherfs::core::audit::AuditOperation::SyncPublish
                    && event.event_kind == cipherfs::core::audit::AuditEventKind::OperationStarted
                {
                    starts.insert(event.operation_id);
                }
            }
        }
        let rounds = background.store_status()[0].successful_sync_count;
        assert!(
            starts.len() as u64 <= rounds + 1,
            "metadata helpers escaped their maintenance boundary: {} starts for {rounds} rounds",
            starts.len()
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_background_rounds_leave_a_directory_store_untouched()
    -> Result<(), Box<dyn std::error::Error>> {
        // Directory times reveal a temporary entry that is already gone.
        fn snapshot(
            path: &std::path::Path,
            out: &mut std::collections::BTreeMap<std::path::PathBuf, std::time::SystemTime>,
        ) -> std::io::Result<()> {
            out.insert(path.to_path_buf(), std::fs::metadata(path)?.modified()?);
            if path.is_dir() {
                for entry in std::fs::read_dir(path)? {
                    snapshot(&entry?.path(), out)?;
                }
            }
            Ok(())
        }
        async fn rounds(background: &BackgroundSync, count: u64) -> bool {
            let target = background.store_status()[0].successful_sync_count + count;
            tokio::time::timeout(Duration::from_secs(60), async {
                while background.store_status()[0].successful_sync_count < target {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok()
        }
        let root = tempfile::tempdir()?;
        let vault = Arc::new(Vault::create(root.path().join("vault"), "test-only")?);
        vault.write_file("fixture", b"idle fixture")?;
        let path = root.path().join("store");
        std::fs::create_dir(&path)?;
        let store = crate::sync::DirectoryObjectStore::open(&path, Default::default())?;
        crate::sync::engine::configure_test_store(&vault, &store, false)?;
        let options = BackgroundSyncOptions {
            stores: crate::sync::configured_background_stores(&vault)?,
            poll_interval: Duration::from_millis(50),
            ..Default::default()
        }
        .with_daemon_audit(true);
        let background = BackgroundSync::start(vault.clone(), options, Default::default()).await?;
        // The first rounds publish the fixture and the resulting positions.
        let settled = rounds(&background, 10).await;
        let mut before = Default::default();
        snapshot(&path, &mut before)?;
        let audit_before = vault.audit_status()?;
        let idled = rounds(&background, 10).await;
        let mut after = Default::default();
        snapshot(&path, &mut after)?;
        let audit_after = vault.audit_status()?;
        background.shutdown().await?;
        assert!(settled && idled, "background rounds did not complete");
        assert!(before.len() > 3, "the fixture was not published");
        assert_eq!(before, after);
        // An idle hour must leave no open audit segment to seal and upload.
        assert!(audit_before.last_durable_event_sequence > 0);
        assert_eq!(
            audit_before.last_durable_event_sequence,
            audit_after.last_durable_event_sequence
        );
        assert_eq!(
            audit_before.outbox_length_bytes,
            audit_after.outbox_length_bytes
        );
        Ok(())
    }

    #[test]
    fn default_options_have_bounded_positive_intervals() {
        let options = BackgroundSyncOptions::default();
        assert!(options.validate().is_ok());
        assert_eq!(options.poll_interval, Duration::from_secs(5));
    }

    #[test]
    fn zero_or_reversed_retry_intervals_are_rejected_before_binding() {
        for options in [
            BackgroundSyncOptions {
                poll_interval: Duration::ZERO,
                ..Default::default()
            },
            BackgroundSyncOptions {
                retry_min_interval: Duration::ZERO,
                ..Default::default()
            },
            BackgroundSyncOptions {
                retry_max_interval: Duration::ZERO,
                ..Default::default()
            },
            BackgroundSyncOptions {
                retry_min_interval: Duration::from_secs(61),
                ..Default::default()
            },
        ] {
            assert!(options.validate().is_err());
        }
    }

    #[test]
    fn overflowing_timer_interval_is_rejected() {
        let options = BackgroundSyncOptions {
            poll_interval: Duration::MAX,
            ..Default::default()
        };
        assert!(options.validate().is_err());
    }

    #[test]
    #[cfg(feature = "iroh-p2p")]
    fn peer_failures_have_no_provider_text_in_status() {
        assert_eq!(
            error_kind(&P2pSyncError::Authentication),
            BackgroundSyncErrorKind::Authentication
        );
        assert_eq!(
            error_kind(&P2pSyncError::Core(Error::Corrupted(
                "private provider context".into()
            ))),
            BackgroundSyncErrorKind::Corrupted
        );
        assert_eq!(
            error_kind(&BackgroundSyncError::Network("private provider context")),
            BackgroundSyncErrorKind::Unavailable
        );
    }
}
