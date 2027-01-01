//! Peer-to-peer segment exchange over Iroh QUIC (`cipherfs-object-sync/1`).
//!
//! TLS proves each side's Iroh NodeId, which is its device identity. A peer
//! exchanges bounded encrypted authority proofs before authorizing either
//! device for ordinary requests. A peer looks like a store: LIST and GET read its held
//! segments, PUT imports a segment, GET_UNIT and GET_UNITS serve locally
//! held ciphertext (one unit, or a batch in one round trip) and NOTIFY
//! announces new local segments. Each served unit states the scheme, key
//! epoch and subtree its bytes are encrypted under: one unit may have several
//! ciphertexts, and the receiver opens and keeps exactly the one it was sent.

use crate::sync::iroh_p2p::{IrohNode, RelayConfig};
use crate::sync::object_store::{
    Fetch, MAX_LIST_PAGE_ENTRIES, MAX_OBJECT_SIZE_BYTES, ObjectEntry, ObjectName, ObjectPage,
    ObjectStore, ObjectStoreError, ObjectStoreLimits, ObjectStoreResult, PutResult,
    validate_page_size, verify_fetched,
};
use crate::sync::{NodeAddr, NodeId};
use crate::sync::{SyncEngineError, SyncReport, VaultSyncEngine};
use cipherfs::core::index::{
    ContentScheme, DeviceId, KeyEpoch, StoreId, SubtreeId, UnitEncryption,
};
use cipherfs::core::{ImportOutcome, Vault};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use std::cell::Cell;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinHandle;

pub(in crate::sync) const P2P_PROTOCOL: &[u8] = b"cipherfs-object-sync/1";
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_MAX_ATTEMPTS: usize = 2;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Bound first response and periods without progress, not the whole transfer.
const CONTENT_PROGRESS_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_CONNECTIONS: usize = 4;
const MAX_PEER_CONNECTIONS: usize = 64;
const MAX_REQUESTS_PER_CONNECTION: usize = 16;
const MAX_NAME_BYTES: usize = 256;

const LIST: u8 = 1;
const GET: u8 = 2;
const PUT: u8 = 3;
const GET_UNIT: u8 = 4;
const NOTIFY: u8 = 5;
const GET_UNITS: u8 = 6;
const AUTHORITY_PROOF: u8 = 7;

/// Most units named in one GET_UNITS request.
const MAX_UNITS_PER_REQUEST: usize = 256;

/// The frame before each served unit's size: scheme code (u32 big-endian),
/// key epoch (32 bytes) and subtree (16 bytes).
const ENCRYPTION_FRAME_BYTES: usize = 52;

fn encryption_frame(encryption: UnitEncryption) -> [u8; ENCRYPTION_FRAME_BYTES] {
    let mut frame = [0; ENCRYPTION_FRAME_BYTES];
    frame[..4].copy_from_slice(&encryption.scheme.code().to_be_bytes());
    frame[4..36].copy_from_slice(&encryption.epoch.0);
    frame[36..].copy_from_slice(&encryption.subtree.0);
    frame
}

fn parse_encryption_frame(frame: &[u8; ENCRYPTION_FRAME_BYTES]) -> Result<UnitEncryption> {
    let mut code = [0; 4];
    code.copy_from_slice(&frame[..4]);
    let mut epoch = [0; 32];
    epoch.copy_from_slice(&frame[4..36]);
    let mut subtree = [0; 16];
    subtree.copy_from_slice(&frame[36..]);
    Ok(UnitEncryption {
        // A scheme this build does not open is kept: the receiver refuses
        // that copy alone and the connection carries on.
        scheme: ContentScheme::from_code(u32::from_be_bytes(code))
            .map_err(|_| P2pSyncError::Protocol("unit names an invalid scheme"))?,
        epoch: KeyEpoch(epoch),
        subtree: SubtreeId(subtree),
    })
}

const OK: u8 = 0;
const MISSING: u8 = 1;
const PRESENT: u8 = 2;
const FAILED: u8 = 3;
const DEFERRED: u8 = 4;
const DENIED: u8 = 5;
const INTEGRITY_FAILED: u8 = 6;
const IGNORED: u8 = 7;

thread_local! {
    // Tokio's blocking pool retains the originating runtime Handle. Its flavor
    // alone cannot distinguish a current-thread executor from a safe worker.
    static CORE_BLOCKING_WORKER: Cell<bool> = const { Cell::new(false) };
}

struct CoreWorkerScope(bool);

impl Drop for CoreWorkerScope {
    fn drop(&mut self) {
        CORE_BLOCKING_WORKER.with(|worker| worker.set(self.0));
    }
}

pub(in crate::sync) fn spawn_core_worker<T: Send + 'static>(
    operation: impl FnOnce() -> T + Send + 'static,
) -> JoinHandle<T> {
    let audit = cipherfs::core::audit::CapturedAuditContext::capture();
    tokio::task::spawn_blocking(move || {
        audit.run(|| {
            let _scope = CoreWorkerScope(CORE_BLOCKING_WORKER.with(|worker| worker.replace(true)));
            operation()
        })
    })
}

/// A failed exchange can be retried; committed segments stay committed.
#[derive(Debug, thiserror::Error)]
pub enum P2pSyncError {
    #[error("P2P peer is not a member of this vault")]
    Authentication,
    #[error("P2P protocol failed: {0}")]
    Protocol(&'static str),
    #[error("P2P network failed: {0}")]
    Network(&'static str),
    #[error(transparent)]
    Core(#[from] cipherfs::core::Error),
    #[error(transparent)]
    Engine(#[from] SyncEngineError),
    #[error(transparent)]
    Store(#[from] ObjectStoreError),
}

type Result<T> = std::result::Result<T, P2pSyncError>;

/// Work done by one exchange, from this device's point of view.
pub type P2pSyncReport = SyncReport;

/// Counts blocking workers and request futures, so shutdown releases every
/// owned Vault handle before it reports completion.
struct BlockingWorkers {
    closed: std::sync::Mutex<bool>,
    active: watch::Sender<usize>,
}

impl BlockingWorkers {
    fn new() -> Arc<Self> {
        let (active, _) = watch::channel(0);
        Arc::new(Self {
            closed: std::sync::Mutex::new(false),
            active,
        })
    }

    fn ensure_open(&self) -> Result<()> {
        let closed = self
            .closed
            .lock()
            .map_err(|_| P2pSyncError::Network("blocking worker registry poisoned"))?;
        if *closed {
            Err(P2pSyncError::Network("P2P synchronization is stopped"))
        } else {
            Ok(())
        }
    }

    fn admit(self: &Arc<Self>) -> Result<BlockingWorker> {
        let closed = self
            .closed
            .lock()
            .map_err(|_| P2pSyncError::Network("blocking worker registry poisoned"))?;
        if *closed {
            return Err(P2pSyncError::Network("P2P synchronization is stopped"));
        }
        self.active.send_modify(|count| *count += 1);
        Ok(BlockingWorker(self.clone()))
    }

    fn spawn<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce() -> T + Send + 'static,
    ) -> Result<JoinHandle<T>> {
        let admission = self.admit()?;
        Ok(spawn_core_worker(move || {
            let value = operation();
            drop(admission);
            value
        }))
    }

    fn close(&self) {
        let mut closed = self
            .closed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *closed = true;
    }

    async fn wait_idle(&self) {
        let mut active = self.active.subscribe();
        loop {
            if *active.borrow_and_update() == 0 {
                return;
            }
            if active.changed().await.is_err() {
                return;
            }
        }
    }
}

struct BlockingWorker(Arc<BlockingWorkers>);

impl Drop for BlockingWorker {
    fn drop(&mut self) {
        self.0.active.send_modify(|count| *count -= 1);
    }
}

struct State {
    vault: Arc<Vault>,
    store_id: StoreId,
    core_queries: Arc<Semaphore>,
    control_queries: Arc<Semaphore>,
    exchanges: Arc<Mutex<()>>,
    blocking_workers: Arc<BlockingWorkers>,
    notifications: watch::Sender<u64>,
    artifact_limits: cipherfs::core::LogicalArtifactLimits,
    audit_daemon: bool,
}

/// The store identity a peer presents: derived from its device identity.
pub fn peer_store_id(device: &DeviceId) -> StoreId {
    let derived = blake3::derive_key(cipherfs::core::format::labels::P2P_STORE_ID, &device.0);
    let mut id = [0u8; 16];
    id.copy_from_slice(&derived[..16]);
    StoreId(id)
}

async fn core_query<T: Send + 'static>(
    state: &State,
    query: impl FnOnce(&Vault) -> cipherfs::core::Result<T> + Send + 'static,
) -> Result<T> {
    let control = state
        .control_queries
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| P2pSyncError::Network("core query admission closed"))?;
    query_worker(state, query, Some(control)).await
}

async fn content_query<T: Send + 'static>(
    state: &State,
    query: impl FnOnce(&Vault) -> cipherfs::core::Result<T> + Send + 'static,
) -> Result<T> {
    query_worker(state, query, None).await
}

async fn query_worker<T: Send + 'static>(
    state: &State,
    query: impl FnOnce(&Vault) -> cipherfs::core::Result<T> + Send + 'static,
    control: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<T> {
    let slot = state
        .core_queries
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| P2pSyncError::Network("core query admission closed"))?;
    let vault = state.vault.clone();
    state
        .blocking_workers
        .spawn(move || {
            let _slot = slot;
            let _control = control;
            query(&vault)
        })?
        .await
        .map_err(|_| P2pSyncError::Network("core query worker stopped"))?
        .map_err(P2pSyncError::Core)
}

/// A listening node that exchanges segments with member peers.
///
/// Iroh authenticates node keys; the vault's member records decide which
/// keys are accepted. Content is fetched on demand from connected peers.
pub struct P2pSyncNode {
    node: IrohNode,
    state: Arc<State>,
    /// One live outgoing connection per peer, reused across exchanges so a
    /// reader on it is never cut off by the next exchange.
    links: std::sync::Mutex<std::collections::HashMap<NodeId, Arc<PeerCiphertextSource>>>,
    stop: watch::Sender<bool>,
    server: std::sync::Mutex<Option<JoinHandle<()>>>,
    connection_tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
    shutdown_gate: Mutex<()>,
}

impl P2pSyncNode {
    /// Bind an unlocked vault with its device key as the node identity, on an
    /// available UDP port with the default artifact budgets.
    pub async fn bind(vault: Arc<Vault>, relay: RelayConfig) -> Result<Self> {
        Self::bind_with_port(
            vault,
            relay,
            0,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
    }

    /// Bind the requested UDP port; zero asks the operating system to select it.
    /// The local artifact budgets bound authority and snapshot transfers; no
    /// peer can select them.
    pub async fn bind_with_port(
        vault: Arc<Vault>,
        relay: RelayConfig,
        port: u16,
        artifact_limits: cipherfs::core::LogicalArtifactLimits,
    ) -> Result<Self> {
        Self::bind_with_audit(vault, relay, port, artifact_limits, false).await
    }
    pub(in crate::sync) async fn bind_with_audit(
        vault: Arc<Vault>,
        relay: RelayConfig,
        port: u16,
        artifact_limits: cipherfs::core::LogicalArtifactLimits,
        audit_daemon: bool,
    ) -> Result<Self> {
        cipherfs::core::audit::AuditContext::background(audit_daemon)
            .scope(Self::bind_inner(
                vault,
                relay,
                port,
                artifact_limits,
                audit_daemon,
            ))
            .await
    }
    async fn bind_inner(
        vault: Arc<Vault>,
        relay: RelayConfig,
        port: u16,
        artifact_limits: cipherfs::core::LogicalArtifactLimits,
        audit_daemon: bool,
    ) -> Result<Self> {
        let (notifications, _) = watch::channel(0);
        let blocking_workers = BlockingWorkers::new();
        let mut state = State {
            vault,
            store_id: StoreId([0; 16]),
            core_queries: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            // Keep the same total worker bound, with one slot available to
            // cached content when metadata or audit work waits on Core.
            control_queries: Arc::new(Semaphore::new(MAX_CONNECTIONS - 1)),
            exchanges: Arc::new(Mutex::new(())),
            blocking_workers,
            notifications,
            artifact_limits,
            audit_daemon,
        };
        let (secret, device) = core_query(&state, |vault| {
            Ok((vault.device_secret_seed()?, vault.device_id()?))
        })
        .await?;
        state.store_id = peer_store_id(&device);
        let node = IrohNode::new_with_secret(&secret, relay, port).await?;
        drop(secret);
        let state = Arc::new(state);
        let endpoint = node.endpoint();
        let (stop, mut stopping) = watch::channel(false);
        let server_state = state.clone();
        let server = tokio::spawn(async move {
            let slots = Arc::new(Semaphore::new(MAX_PEER_CONNECTIONS));
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = stopping.changed() => break,
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                    incoming = endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        let Ok(slot) = slots.clone().try_acquire_owned() else {
                            incoming.refuse();
                            continue;
                        };
                        let state = server_state.clone();
                        tasks.spawn(cipherfs::core::audit::AuditContext::background(state.audit_daemon).scope(async move {
                            let _slot = slot;
                            if let Ok(Ok(connection)) =
                                tokio::time::timeout(CONNECT_ATTEMPT_TIMEOUT, async move { incoming.await }).await
                            {
                                let _ = serve_connection(state, connection, true).await;
                            }
                        }));
                    }
                }
            }
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        });
        Ok(Self {
            node,
            state,
            links: std::sync::Mutex::new(std::collections::HashMap::new()),
            stop,
            server: std::sync::Mutex::new(Some(server)),
            connection_tasks: std::sync::Mutex::new(Vec::new()),
            shutdown_gate: Mutex::new(()),
        })
    }

    pub async fn node_addr(&self) -> Result<NodeAddr> {
        self.state.blocking_workers.ensure_open()?;
        let mut stopping = self.stop.subscribe();
        if *stopping.borrow() {
            return Err(P2pSyncError::Network("node is closed"));
        }
        let address = tokio::select! {
            biased;
            _ = stopping.changed() => return Err(P2pSyncError::Network("node is closed")),
            address = self.node.node_addr() => address?,
        };
        self.state.blocking_workers.ensure_open()?;
        Ok(address)
    }

    pub fn node_id(&self) -> NodeId {
        self.node.node_id()
    }

    /// Changes whenever a member peer announces new segments.
    pub fn notifications(&self) -> watch::Receiver<u64> {
        self.state.notifications.subscribe()
    }

    /// The live link to `peer`, or a new connection registered as a content
    /// source. A replacement is registered before the closed link it
    /// replaces is released, so a reader always finds a usable source.
    async fn link(&self, peer: NodeAddr) -> Result<Arc<PeerCiphertextSource>> {
        let peer_id = peer.node_id;
        let existing = self
            .links
            .lock()
            .map_err(|_| P2pSyncError::Network("peer link registry poisoned"))?
            .get(&peer_id)
            .filter(|link| !link.is_closed_link())
            .cloned();
        if let Some(link) = existing {
            authorize_connection(&self.state, &link.store.connection).await?;
            // A content-only or reverse route may have replaced this source
            // and then failed. Re-register the healthy route on every exchange.
            let source: Arc<dyn cipherfs::core::storage::CiphertextSource> = link.clone();
            core_query(&self.state, move |vault| vault.add_content_source(source)).await?;
            return Ok(link);
        }
        let connection = self.connect_peer(peer).await?;
        let guard = ConnectionGuard::new(connection.clone());
        self.serve_reverse(connection.clone())?;
        let link = Arc::new(PeerCiphertextSource {
            store: RemoteObjectStore {
                connection,
                runtime: tokio::runtime::Handle::current(),
                cancelled: guard.cancelled.clone(),
            },
            source_id: peer_source_id(peer_id.as_bytes()),
            _connection_guard: Some(guard),
        });
        let source: Arc<dyn cipherfs::core::storage::CiphertextSource> = link.clone();
        core_query(&self.state, move |vault| vault.add_content_source(source)).await?;
        self.links
            .lock()
            .map_err(|_| P2pSyncError::Network("peer link registry poisoned"))?
            .insert(peer_id, link.clone());
        Ok(link)
    }

    /// Exchange segments with `peer` in both directions. The connection
    /// stays open as a content source and is reused by the next exchange.
    pub async fn synchronize(&self, peer: NodeAddr) -> Result<P2pSyncReport> {
        self.synchronize_with_publication_barrier(peer, false).await
    }

    /// Complete a foreground exchange, including its signed publication tail.
    pub async fn synchronize_and_wait(&self, peer: NodeAddr) -> Result<P2pSyncReport> {
        self.synchronize_with_publication_barrier(peer, true).await
    }

    async fn synchronize_with_publication_barrier(
        &self,
        peer: NodeAddr,
        publication_barrier: bool,
    ) -> Result<P2pSyncReport> {
        cipherfs::core::audit::AuditContext::background(self.state.audit_daemon)
            .scope(async move {
                self.state.blocking_workers.ensure_open()?;
                let link = self.link(peer).await?;
                let serial = self.state.exchanges.clone().lock_owned().await;
                let vault = self.state.vault.clone();
                let engine_store = link.store.clone();
                let artifact_limits = self.state.artifact_limits;
                let report = self
                    .state
                    .blocking_workers
                    .spawn(move || -> Result<SyncReport> {
                        let _serial = serial;
                        Ok(VaultSyncEngine::new(&vault, &engine_store)
                            .with_logical_artifact_limits(artifact_limits)
                            .with_publication_barrier(publication_barrier)
                            .synchronize()?)
                    })?
                    .await
                    .map_err(|_| P2pSyncError::Network("synchronization worker stopped"))??;
                if report.uploaded_segments > 0 {
                    // Prompt the peer to pass new segments on to its own peers.
                    notify(&link.store.connection).await?;
                }
                Ok(report)
            })
            .await
    }

    /// Fetch the content this device should hold from every connected
    /// source (see `Vault::fetch_missing_content`).
    pub async fn fetch_content(&self) -> Result<cipherfs::core::ContentFetchReport> {
        cipherfs::core::audit::AuditContext::background(self.state.audit_daemon)
            .scope(async move {
                self.state.blocking_workers.ensure_open()?;
                let vault = self.state.vault.clone();
                Ok(self
                    .state
                    .blocking_workers
                    .spawn(move || vault.fetch_missing_content())?
                    .await
                    .map_err(|_| P2pSyncError::Network("content fetch worker stopped"))??)
            })
            .await
    }

    /// Connect to a member peer only to read its content later.
    pub async fn connect_content_peer(&self, peer: NodeAddr) -> Result<()> {
        cipherfs::core::audit::AuditContext::background(self.state.audit_daemon)
            .scope(async move {
                self.state.blocking_workers.ensure_open()?;
                let peer_id = peer.node_id;
                let connection = self.connect_content_connection(peer).await?;
                let guard = ConnectionGuard::new(connection.clone());
                self.serve_reverse(connection.clone())?;
                let source = Arc::new(PeerCiphertextSource {
                    store: RemoteObjectStore {
                        connection,
                        runtime: tokio::runtime::Handle::current(),
                        cancelled: guard.cancelled.clone(),
                    },
                    source_id: peer_source_id(peer_id.as_bytes()),
                    _connection_guard: Some(guard),
                });
                core_query(&self.state, move |vault| vault.add_content_source(source)).await
            })
            .await
    }

    /// A foreground cold probe waits only for completed authenticated TLS.
    /// The stable Iroh API has no earlier authenticated DISCO progress signal.
    /// Owned background peer loops keep their longer independent connect attempts.
    async fn connect_content_connection(&self, peer: NodeAddr) -> Result<Connection> {
        self.state.blocking_workers.ensure_open()?;
        let endpoint = self.node.endpoint();
        let mut stopping = self.stop.subscribe();
        if *stopping.borrow() {
            return Err(P2pSyncError::Network("node is closed"));
        }
        let connection = tokio::select! {
            biased;
            _ = stopping.changed() => return Err(P2pSyncError::Network("node is closed")),
            result = tokio::time::timeout(
                CONTENT_PROGRESS_TIMEOUT, endpoint.connect(peer, P2P_PROTOCOL),
            ) => result
                .map_err(|_| P2pSyncError::Network("content peer did not respond"))?
                .map_err(|_| P2pSyncError::Network("connection failed"))?,
        };
        let mut pending = PendingConnection(Some(connection.clone()));
        self.state.blocking_workers.ensure_open()?;
        // Transport liveness does not authorize membership. The shared exchange
        // owns its complete phase budget; only successful Core admission can
        // register this connection as a source.
        exchange_authority_with_progress(&self.state, &connection, false, true).await?;
        pending.0.take();
        Ok(connection)
    }

    /// Serve the peer's requests on a connection this node opened.
    fn serve_reverse(&self, connection: Connection) -> Result<()> {
        let mut tasks = self
            .connection_tasks
            .lock()
            .map_err(|_| P2pSyncError::Network("connection registry poisoned"))?;
        self.state.blocking_workers.ensure_open()?;
        tasks.retain(|task| !task.is_finished());
        let state = self.state.clone();
        tasks.push(tokio::spawn(
            cipherfs::core::audit::AuditContext::background(state.audit_daemon).scope(async move {
                let _ = serve_connection(state, connection, false).await;
            }),
        ));
        Ok(())
    }

    async fn connect_peer(&self, peer: NodeAddr) -> Result<Connection> {
        let mut stopping = self.stop.subscribe();
        if *stopping.borrow() {
            return Err(P2pSyncError::Network("node is closed"));
        }
        tokio::select! {
            biased;
            _ = stopping.changed() => Err(P2pSyncError::Network("node is closed")),
            result = self.connect_peer_inner(peer) => result,
        }
    }

    async fn connect_peer_inner(&self, peer: NodeAddr) -> Result<Connection> {
        // Keep two bounded native attempts on the owned long connection path.
        // Foreground cold probes never join this background retry window.
        let endpoint = self.node.endpoint();
        let mut error = P2pSyncError::Network("connection failed");
        for _ in 0..CONNECT_MAX_ATTEMPTS {
            self.state.blocking_workers.ensure_open()?;
            match tokio::time::timeout(
                CONNECT_ATTEMPT_TIMEOUT,
                endpoint.connect(peer.clone(), P2P_PROTOCOL),
            )
            .await
            {
                Ok(Ok(connection)) => {
                    let mut pending = PendingConnection(Some(connection.clone()));
                    match exchange_authority(&self.state, &connection, false).await {
                        Ok(()) => {
                            pending.0.take();
                            return Ok(connection);
                        }
                        Err(error) => {
                            if matches!(&error, P2pSyncError::Network("authority proof timed out"))
                            {
                                connection.close(1u32.into(), b"authority proof timed out");
                            } else {
                                connection.close(1u32.into(), b"authority proof rejected");
                            }
                            return Err(error);
                        }
                    }
                }
                Ok(Err(_)) => error = P2pSyncError::Network("connection failed"),
                Err(_) => error = P2pSyncError::Network("connection timed out"),
            }
        }
        Err(error)
    }

    pub async fn shutdown(&self) -> Result<()> {
        cipherfs::core::audit::AuditContext::background(self.state.audit_daemon)
            .scope(async move {
                self.state.blocking_workers.close();
                self.stop.send_replace(true);
                let _shutdown = self.shutdown_gate.lock().await;
                let server = self
                    .server
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .take();
                let server_result = if let Some(server) = server {
                    server
                        .await
                        .map_err(|_| P2pSyncError::Network("server stopped unexpectedly"))
                } else {
                    Ok(())
                };
                // Closing the endpoint wakes blocking remote readers before we join them.
                let endpoint_result = self.node.shutdown().await;
                self.links
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .clear();
                let tasks = std::mem::take(
                    &mut *self
                        .connection_tasks
                        .lock()
                        .unwrap_or_else(|error| error.into_inner()),
                );
                for task in tasks {
                    task.abort();
                    let _ = task.await;
                }
                self.state.blocking_workers.wait_idle().await;
                server_result?;
                endpoint_result?;
                Ok(())
            })
            .await
    }
}

impl Drop for P2pSyncNode {
    fn drop(&mut self) {
        self.state.blocking_workers.close();
        self.stop.send_replace(true);
        if let Ok(server) = self.server.get_mut() {
            if let Some(server) = server.take() {
                server.abort();
            }
        }
        if let Ok(mut tasks) = self.connection_tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
    }
}

struct ConnectionGuard {
    connection: Connection,
    cancelled: Arc<AtomicBool>,
}

/// A cancelled initial handshake must not leave an unowned live connection.
struct PendingConnection(Option<Connection>);

impl Drop for PendingConnection {
    fn drop(&mut self) {
        if let Some(connection) = &self.0 {
            connection.close(0u32.into(), b"connection attempt cancelled");
        }
    }
}

fn peer_source_id(identity: &[u8; 32]) -> String {
    format!("p2p:{}", DeviceId(*identity))
}

impl ConnectionGuard {
    fn new(connection: Connection) -> Self {
        Self {
            connection,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.connection
            .close(0u32.into(), b"cipherfs exchange ended");
    }
}

async fn authorize_connection(state: &State, connection: &Connection) -> Result<()> {
    let remote = DeviceId(*connection.remote_id().as_bytes());
    if core_query(state, move |vault| {
        Ok(vault.is_member(&remote)? && vault.is_member(&vault.device_id()?)?)
    })
    .await?
    {
        Ok(())
    } else {
        connection.close(1u32.into(), b"device not authorized");
        Err(P2pSyncError::Authentication)
    }
}

async fn authority_frame<const N: usize>(recv: &mut RecvStream, bounded: bool) -> Result<[u8; N]> {
    if bounded {
        let mut bytes = [0; N];
        authority_read_progress_exact(recv, &mut bytes).await?;
        Ok(bytes)
    } else {
        read_array(recv).await
    }
}

async fn authority_read_progress_exact(recv: &mut RecvStream, bytes: &mut [u8]) -> Result<()> {
    let mut received_bytes = 0;
    while received_bytes < bytes.len() {
        let count = content_progress(async {
            recv.read(&mut bytes[received_bytes..])
                .await
                .map_err(|_| P2pSyncError::Network("authority transfer interrupted"))?
                .filter(|count| *count > 0)
                .ok_or(P2pSyncError::Network("truncated authority proof"))
        })
        .await?;
        received_bytes += count;
    }
    Ok(())
}

async fn authority_write(send: &mut SendStream, bytes: &[u8], bounded: bool) -> Result<()> {
    if !bounded {
        return write_all(send, bytes).await;
    }
    let mut written_bytes = 0;
    while written_bytes < bytes.len() {
        let end_bytes = (written_bytes + 64 * 1024).min(bytes.len());
        let count = content_progress(async {
            send.write(&bytes[written_bytes..end_bytes])
                .await
                .map_err(|_| P2pSyncError::Network("authority stream write failed"))
        })
        .await?;
        if count == 0 {
            return Err(P2pSyncError::Network("authority stream made no progress"));
        }
        written_bytes += count;
    }
    Ok(())
}

/// Only the dialer opens the proof stream; the acceptor answers on it.
/// Reverse request serving starts after this phase, avoiding mutual handshake waits.
async fn exchange_authority(state: &State, connection: &Connection, accepted: bool) -> Result<()> {
    exchange_authority_with_progress(state, connection, accepted, false).await
}

async fn exchange_authority_with_progress(
    state: &State,
    connection: &Connection,
    accepted: bool,
    bounded: bool,
) -> Result<()> {
    // Peers cannot select a larger total: only the local immutable artifact
    // budget can, and every phase below keeps its own fixed deadline.
    authority_budget::exchange(exchange_authority_phases(
        state, connection, accepted, bounded,
    ))
    .await
}

async fn exchange_authority_phases(
    state: &State,
    connection: &Connection,
    accepted: bool,
    bounded: bool,
) -> Result<()> {
    let role = if accepted { "acceptor" } else { "initiator" };
    let (mut send, mut recv) = authority_budget::phase(role, "open", REQUEST_TIMEOUT, async {
        let opening = async {
            if accepted {
                connection.accept_bi().await
            } else {
                connection.open_bi().await
            }
            .map_err(|_| P2pSyncError::Network("authority proof stream failed"))
        };
        let (mut send, mut recv) = if bounded {
            content_progress(opening).await?
        } else {
            opening.await?
        };
        if accepted && authority_frame::<1>(&mut recv, bounded).await?[0] != AUTHORITY_PROOF {
            authority_write(&mut send, &[DENIED], bounded).await?;
            finish(&mut send)?;
            return Err(P2pSyncError::Authentication);
        }
        Ok((send, recv))
    })
    .await?;
    exchange_authority_proofs(
        state,
        connection,
        &mut send,
        &mut recv,
        accepted,
        state.artifact_limits,
    )
    .await?;
    authority_budget::phase(
        role,
        "authorize",
        REQUEST_TIMEOUT,
        authorize_connection(state, connection),
    )
    .await
}

/// Each distinct local preparation/admission or one-way transfer phase has a
/// finite budget, plus a fixed total cap. Every physical transfer keeps the
/// 120s absolute and 1s idle caps.
async fn exchange_authority_proofs(
    state: &State,
    connection: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    accepted: bool,
    limits: cipherfs::core::LogicalArtifactLimits,
) -> Result<()> {
    use crate::sync::peer_artifact::{self, ArtifactKind, TransferLimits};
    let transfer = TransferLimits {
        logical: limits,
        absolute_timeout: REQUEST_TIMEOUT,
    };
    let role = if accepted { "acceptor" } else { "initiator" };
    let mut partial = PendingConnection(Some(connection.clone()));
    let remote = DeviceId(*connection.remote_id().as_bytes());
    if !accepted {
        let bytes = authority_budget::phase(
            role,
            "export_encode",
            REQUEST_TIMEOUT,
            core_query(state, move |vault| {
                let proof = vault.export_peer_authority_proof(limits)?;
                peer_artifact::encode_proof(&proof, limits)
            }),
        )
        .await?;
        authority_budget::phase(role, "send_proof", REQUEST_TIMEOUT, async {
            authority_write(send, &[AUTHORITY_PROOF], true).await?;
            peer_artifact::send(send, ArtifactKind::AuthorityProof, &bytes, transfer).await?;
            finish(send)
        })
        .await?;
        // The remote may still finish receiving our buffered final bytes, then
        // separately admit, repair and export. Give precisely those four bounded
        // phases time to finish; an OK byte grants neither membership nor keys.
        let response = authority_budget::phase(
            role,
            "remote_receive_admit_repair_export",
            authority_budget::RESPONSE_PREPARATION_TIMEOUT,
            authority_frame::<1>(recv, false),
        )
        .await?;
        if response[0] != OK {
            return Err(P2pSyncError::Authentication);
        }
    }
    let bytes = authority_budget::phase(role, "receive_proof", REQUEST_TIMEOUT, async {
        let bytes = peer_artifact::receive(recv, ArtifactKind::AuthorityProof, transfer).await?;
        content_progress(expect_eof(recv)).await?;
        Ok(bytes)
    })
    .await?;
    // Dropping a timed-out future cannot preempt synchronous Core work. Its
    // existing BlockingWorkers admission remains live until actual completion;
    // node shutdown still closes admission and drains that owned worker.
    authority_budget::phase(
        role,
        "decode_admit",
        REQUEST_TIMEOUT,
        core_query(state, move |vault| {
            let proof = peer_artifact::decode_proof(&bytes, limits)?;
            vault.admit_authority_proof(remote, &proof, limits)
        }),
    )
    .await?;
    if accepted {
        authority_budget::phase(
            role,
            "repair_keys",
            REQUEST_TIMEOUT,
            core_query(state, Vault::repair_member_epoch_keys),
        )
        .await?;
        let bytes = authority_budget::phase(
            role,
            "export_encode",
            REQUEST_TIMEOUT,
            core_query(state, move |vault| {
                let proof = vault.export_peer_authority_proof(limits)?;
                peer_artifact::encode_proof(&proof, limits)
            }),
        )
        .await?;
        authority_budget::phase(role, "send_proof", REQUEST_TIMEOUT, async {
            authority_write(send, &[OK], true).await?;
            peer_artifact::send(send, ArtifactKind::AuthorityProof, &bytes, transfer).await?;
            finish(send)
        })
        .await?;
    }
    partial.0.take();
    Ok(())
}

/// Serve requests on one connection. Accepted connections also become a
/// content source when the remote device is a member.
async fn serve_connection(state: Arc<State>, connection: Connection, accepted: bool) -> Result<()> {
    if accepted {
        let handshake = exchange_authority(&state, &connection, true).await;
        if handshake.is_err() {
            connection.close(1u32.into(), b"authority proof rejected");
            return Err(P2pSyncError::Authentication);
        }
    }
    let remote = DeviceId(*connection.remote_id().as_bytes());
    if !core_query(&state, move |vault| {
        Ok(vault.is_member(&remote)? && vault.is_member(&vault.device_id()?)?)
    })
    .await?
    {
        connection.close(1u32.into(), b"device not authorized");
        return Err(P2pSyncError::Authentication);
    }
    let mut authorization_tick = tokio::time::interval(Duration::from_millis(100));
    let content = match core_query(&state, move |vault| vault.peer_content_access(remote)).await {
        Ok(content) => content,
        Err(P2pSyncError::Core(cipherfs::core::Error::PermissionDenied(_))) => {
            connection.close(1u32.into(), b"device not authorized");
            return Err(P2pSyncError::Authentication);
        }
        Err(error) => return Err(error),
    };
    let mut authorization_check: Option<
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool>> + Send>>,
    > = None;
    let mut source_registered = false;
    let mut requests = tokio::task::JoinSet::new();
    let result = loop {
        if accepted
            && !source_registered
            && core_query(&state, move |vault| vault.is_member(&remote)).await?
        {
            // A reverse content route while the remote keeps the connection
            // open. The remote owns it: replacing this source never closes
            // a connection the remote may still be reading from.
            let store = RemoteObjectStore {
                connection: connection.clone(),
                runtime: tokio::runtime::Handle::current(),
                cancelled: Arc::new(AtomicBool::new(false)),
            };
            let source = Arc::new(PeerCiphertextSource {
                store,
                source_id: peer_source_id(&remote.0),
                _connection_guard: None,
            });
            core_query(&state, move |vault| vault.add_content_source(source)).await?;
            source_registered = true;
        }
        tokio::select! {
            biased;
            completed = requests.join_next(), if !requests.is_empty() => {
                if let Some(Err(_)) = completed {
                    break Err(P2pSyncError::Network("peer request worker stopped"));
                }
            }
            checked = async {
                match authorization_check.as_mut() {
                    Some(check) => check.await,
                    None => std::future::pending().await,
                }
            }, if authorization_check.is_some() => {
                authorization_check = None;
                if !checked? {
                    connection.close(1u32.into(), b"device revoked");
                    break Err(P2pSyncError::Authentication);
                }
                // A durable audit can outlast the interval. Replaying overdue
                // checks in this biased loop would starve incoming streams.
                // Each request still checks current membership before serving.
                authorization_tick.reset();
            }
            _ = authorization_tick.tick(), if authorization_check.is_none() => {
                let state = state.clone();
                // Poll the audit-backed periodic check alongside incoming
                // streams; unrelated Core work must not stop stream admission.
                authorization_check = Some(Box::pin(async move {
                    core_query(&state, move |vault| Ok(vault.is_member(&remote)? && vault.is_member(&vault.device_id()?)?)).await
                }));
            }
            streams = connection.accept_bi(), if requests.len() < MAX_REQUESTS_PER_CONNECTION => {
                let Ok((send, recv)) = streams else { break Ok(()) };
                let admission = state.blocking_workers.admit()?;
                let state = state.clone();
                let content = content.clone();
                // JoinSet tasks do not inherit the connection's audit context.
                let audit = cipherfs::core::audit::CapturedAuditContext::capture();
                requests.spawn(audit.scope(async move {
                    let _admission = admission;
                    let _ = tokio::time::timeout(
                        REQUEST_TIMEOUT,
                        serve_request(&state, remote, content, send, recv),
                    )
                    .await;
                }));
            }
        }
    };
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    result
}

async fn serve_request(
    state: &Arc<State>,
    remote: DeviceId,
    content: cipherfs::core::vault::PeerContentAccess,
    mut send: SendStream,
    mut recv: RecvStream,
) -> Result<()> {
    let opcode = read_array::<1>(&mut recv).await?[0];
    let member = if matches!(opcode, GET_UNIT | GET_UNITS) {
        let content = content.clone();
        content_query(state, move |_| content.is_authorized()).await?
    } else {
        core_query(state, move |vault| {
            Ok(vault.is_member(&remote)? && vault.is_member(&vault.device_id()?)?)
        })
        .await?
    };
    let result = match opcode {
        LIST if member => serve_list(state, &mut send, &mut recv).await,
        GET if member => serve_get(state, &mut send, &mut recv).await,
        PUT if member => serve_put(state, remote, member, &mut send, &mut recv).await,
        GET_UNIT if member => serve_unit(state, content, &mut send, &mut recv).await,
        GET_UNITS if member => serve_units(state, content, &mut send, &mut recv).await,
        NOTIFY if member => {
            expect_eof(&mut recv).await?;
            state
                .notifications
                .send_modify(|revision| *revision = revision.wrapping_add(1));
            write_all(&mut send, &[OK]).await?;
            finish(&mut send)
        }
        LIST | GET | PUT | GET_UNIT | GET_UNITS | NOTIFY => {
            write_all(&mut send, &[DENIED]).await?;
            finish(&mut send)
        }
        _ => Err(P2pSyncError::Protocol("unknown request")),
    };
    if result.is_err() {
        let _ = write_all(&mut send, &[FAILED]).await;
        let _ = finish(&mut send);
    }
    result
}

async fn serve_list(
    state: &Arc<State>,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    let prefix = read_string(recv).await?;
    let after = match read_array::<1>(recv).await?[0] {
        0 => None,
        1 => Some(read_string(recv).await?),
        _ => return Err(P2pSyncError::Protocol("invalid list cursor tag")),
    };
    let page_size = u16::from_be_bytes(read_array::<2>(recv).await?) as usize;
    validate_page_size(page_size)?;
    expect_eof(recv).await?;
    let store_id = state.store_id;
    let page = core_query(state, move |vault| {
        let mut names: Vec<String> = vec![ObjectName::Store(store_id).to_string()];
        if prefix.starts_with("i/") || "i/".starts_with(prefix.as_str()) {
            let floor = match &after {
                Some(after) if after.as_str() > prefix.as_str() => Some(after.clone()),
                _ if prefix.len() > 2 => Some(prefix.clone()),
                _ => after.clone(),
            };
            names.extend(
                vault
                    .list_segments(floor.as_deref(), page_size + 1)?
                    .into_iter()
                    .map(|name| name.to_string()),
            );
        }
        names.retain(|name| {
            name.starts_with(prefix.as_str())
                && after
                    .as_ref()
                    .is_none_or(|after| name.as_str() > after.as_str())
        });
        names.sort();
        names.dedup();
        let has_more = names.len() > page_size;
        names.truncate(page_size);
        Ok(ObjectPage {
            next_after: if has_more {
                names.last().cloned()
            } else {
                None
            },
            entries: names
                .into_iter()
                .map(|name| ObjectEntry {
                    size_bytes: ObjectName::parse(&name)
                        .and_then(|name| name.expected_content())
                        .map_or(0, |(_, len)| len),
                    name,
                })
                .collect(),
        })
    })
    .await?;
    write_all(send, &[OK]).await?;
    write_all(send, &(page.entries.len() as u16).to_be_bytes()).await?;
    for entry in &page.entries {
        write_string(send, &entry.name).await?;
        write_all(send, &entry.size_bytes.to_be_bytes()).await?;
    }
    match &page.next_after {
        Some(next) => {
            write_all(send, &[1]).await?;
            write_string(send, next).await?;
        }
        None => write_all(send, &[0]).await?,
    }
    finish(send)
}

async fn serve_get(state: &Arc<State>, send: &mut SendStream, recv: &mut RecvStream) -> Result<()> {
    let name = read_string(recv).await?;
    expect_eof(recv).await?;
    let store_id = state.store_id;
    let payload = core_query(state, move |vault| {
        Ok(match parse_peer_object_name(&name) {
            Some(ObjectName::Store(id)) if id == store_id => Some(Vec::new()),
            Some(name @ ObjectName::Segment { .. }) => vault.read_segment(&name)?,
            _ => None,
        })
    })
    .await?;
    write_payload(send, payload).await
}

/// Unsupported and malformed names never contribute to peer authorization.
fn parse_peer_object_name(name: &str) -> Option<ObjectName> {
    match ObjectName::parse_checked(name) {
        Ok(name) => Some(name),
        Err(_error) => {
            tracing::warn!(
                error_code = "invalid_peer_object_name",
                "Peer object name ignored"
            );
            None
        }
    }
}

async fn serve_unit(
    state: &Arc<State>,
    content: cipherfs::core::vault::PeerContentAccess,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    let hash = read_array::<32>(recv).await?;
    expect_eof(recv).await?;
    // Serve only locally held ciphertext; never fetch recursively for a peer.
    let payload = match content_query(state, move |_| content.fetch_unit(&hash)).await {
        Ok(payload) => payload,
        Err(P2pSyncError::Core(cipherfs::core::Error::Corrupted(_))) => {
            write_all(send, &[INTEGRITY_FAILED]).await?;
            return finish(send);
        }
        Err(P2pSyncError::Core(cipherfs::core::Error::PermissionDenied(_))) => {
            write_all(send, &[DENIED]).await?;
            return finish(send);
        }
        Err(_) => None,
    };
    write_unit_payload(send, payload).await
}

async fn serve_units(
    state: &Arc<State>,
    content: cipherfs::core::vault::PeerContentAccess,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    let count = u16::from_be_bytes(read_array::<2>(recv).await?) as usize;
    if count == 0 || count > MAX_UNITS_PER_REQUEST {
        return Err(P2pSyncError::Protocol("invalid unit batch size"));
    }
    let mut hashes = Vec::with_capacity(count);
    for _ in 0..count {
        hashes.push(read_array::<32>(recv).await?);
    }
    expect_eof(recv).await?;
    // Serve only locally held ciphertext, within one object's size budget;
    // units past the budget are reported missing and fetched again singly.
    let mut budget = MAX_OBJECT_SIZE_BYTES;
    write_all(send, &[OK]).await?;
    for hash in hashes {
        let payload = if budget == 0 {
            None
        } else {
            let content = content.clone();
            content_query(state, move |_| match content.fetch_unit(&hash) {
                Err(error @ cipherfs::core::Error::PermissionDenied(_)) => Err(error),
                result => Ok(result.ok().flatten()),
            })
            .await?
        };
        match payload {
            Some((encryption, payload)) if payload.len() as u64 <= budget => {
                budget -= payload.len() as u64;
                write_all(send, &[OK]).await?;
                write_all(send, &encryption_frame(encryption)).await?;
                write_all(send, &(payload.len() as u64).to_be_bytes()).await?;
                write_all(send, &payload).await?;
            }
            _ => write_all(send, &[MISSING]).await?,
        }
    }
    finish(send)
}

async fn write_payload(send: &mut SendStream, payload: Option<Vec<u8>>) -> Result<()> {
    match payload {
        None => write_all(send, &[MISSING]).await?,
        Some(payload) => {
            write_all(send, &[OK]).await?;
            write_all(send, &(payload.len() as u64).to_be_bytes()).await?;
            write_all(send, &payload).await?;
        }
    }
    finish(send)
}

/// A served unit: its encryption frame, then its size and bytes.
async fn write_unit_payload(
    send: &mut SendStream,
    payload: Option<(UnitEncryption, Vec<u8>)>,
) -> Result<()> {
    match payload {
        None => write_all(send, &[MISSING]).await?,
        Some((encryption, payload)) => {
            write_all(send, &[OK]).await?;
            write_all(send, &encryption_frame(encryption)).await?;
            write_all(send, &(payload.len() as u64).to_be_bytes()).await?;
            write_all(send, &payload).await?;
        }
    }
    finish(send)
}

async fn serve_put(
    state: &Arc<State>,
    remote: DeviceId,
    member: bool,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    let name = read_string(recv).await?;
    let payload = read_sized(recv).await?;
    expect_eof(recv).await?;
    let parsed = parse_peer_object_name(&name);
    let allowed = match parsed {
        Some(ObjectName::Segment { device, .. }) => member || device == remote,
        _ => false,
    };
    if !allowed {
        write_all(send, &[DENIED]).await?;
        return finish(send);
    }
    if !parsed.is_some_and(|name| name.matches_payload(&payload)) {
        write_all(send, &[INTEGRITY_FAILED]).await?;
        return finish(send);
    }
    let limits = state.artifact_limits;
    let status = match core_query(state, move |vault| {
        vault.import_segment_with_limits(&payload, limits)
    })
    .await
    {
        Ok(ImportOutcome::Imported) => OK,
        Ok(ImportOutcome::Duplicate) => PRESENT,
        Ok(ImportOutcome::Deferred { .. }) => DEFERRED,
        Ok(ImportOutcome::Ignored | ImportOutcome::Held) => IGNORED,
        Ok(ImportOutcome::Rejected(_)) => DENIED,
        // A version names a page whose carrying segments an anchor
        // compacted away; its author re-sends the page in a later segment.
        // The pusher stops at this segment, and this device's own pull from
        // the peer offers the later segments of that author.
        Err(P2pSyncError::Core(cipherfs::core::Error::NotFound(_))) => DEFERRED,
        Err(P2pSyncError::Core(cipherfs::core::Error::Corrupted(_))) => INTEGRITY_FAILED,
        Err(error) => return Err(error),
    };
    write_all(send, &[status]).await?;
    finish(send)
}

async fn notify(connection: &Connection) -> Result<()> {
    tokio::time::timeout(REQUEST_TIMEOUT, async {
        let (mut send, mut recv) = request(connection, NOTIFY).await?;
        finish(&mut send)?;
        let status = read_array::<1>(&mut recv).await?[0];
        expect_eof(&mut recv).await?;
        match status {
            OK => Ok(()),
            DENIED => Err(P2pSyncError::Authentication),
            _ => Err(P2pSyncError::Protocol("notification failed")),
        }
    })
    .await
    .map_err(|_| P2pSyncError::Network("notification timed out"))?
}

/// Blocking store facade over a peer connection, for the sync engine and
/// content reads running on blocking workers.
#[derive(Clone)]
struct RemoteObjectStore {
    connection: Connection,
    runtime: tokio::runtime::Handle,
    cancelled: Arc<AtomicBool>,
}

impl RemoteObjectStore {
    fn run<T>(
        &self,
        operation: impl std::future::Future<Output = Result<T>>,
    ) -> ObjectStoreResult<T> {
        if self.cancelled.load(Ordering::Acquire) || self.connection.close_reason().is_some() {
            return Err(ObjectStoreError::Transport("P2P exchange cancelled"));
        }
        let result = self.runtime.block_on(async {
            tokio::time::timeout(REQUEST_TIMEOUT, operation)
                .await
                .map_err(|_| ObjectStoreError::Transport("P2P request timed out"))?
                .map_err(|error| match error {
                    P2pSyncError::Store(error) => error,
                    P2pSyncError::Authentication => {
                        ObjectStoreError::Transport("P2P peer refused this device")
                    }
                    _ => ObjectStoreError::Transport("P2P request failed"),
                })
        });
        if matches!(result, Err(ObjectStoreError::Transport(_))) {
            // Invalidate the failed route once; later foreground reads never
            // wait for it, and the independent peer loop can establish a new one.
            self.connection
                .close(1u32.into(), b"content transport unavailable");
        }
        result
    }

    fn fetch_unit(&self, hash: [u8; 32]) -> ObjectStoreResult<Option<(UnitEncryption, Vec<u8>)>> {
        self.run(async {
            let (mut recv, status) = first_content_response(async {
                let (mut send, recv) = request(&self.connection, GET_UNIT).await?;
                write_all(&mut send, &hash).await?;
                let deadline = tokio::time::Instant::now() + CONTENT_PROGRESS_TIMEOUT;
                finish(&mut send)?;
                Ok((recv, deadline))
            })
            .await?;
            match status {
                OK => {
                    let encryption = read_encryption(&mut recv).await?;
                    let payload = read_content_sized(&mut recv).await?;
                    content_progress(expect_eof(&mut recv)).await?;
                    // A unit is named by its plaintext; the local content
                    // store opens it under the stated encryption before keeping it.
                    Ok(Some((encryption, payload)))
                }
                MISSING => Ok(None),
                INTEGRITY_FAILED => Err(ObjectStoreError::Integrity.into()),
                DENIED => Err(P2pSyncError::Authentication),
                _ => Err(P2pSyncError::Protocol("unit read failed")),
            }
        })
    }
}

impl RemoteObjectStore {
    fn fetch_units(&self, hashes: &[[u8; 32]]) -> cipherfs::core::Result<Vec<([u8; 32], Vec<u8>)>> {
        let mut found = Vec::new();
        self.fetch_units_to(hashes, &mut |hash, _, bytes| {
            found.push((hash, bytes.to_vec()));
            Ok(())
        })?;
        Ok(found)
    }

    /// Units the peer holds among `hashes`, in batched round trips.
    fn fetch_units_to(
        &self,
        hashes: &[[u8; 32]],
        accept: &mut dyn FnMut(
            [u8; 32],
            cipherfs::core::storage::StatedEncryption,
            &[u8],
        ) -> cipherfs::core::Result<()>,
    ) -> cipherfs::core::Result<()> {
        let mut sink_error = None;
        for batch in hashes.chunks(MAX_UNITS_PER_REQUEST) {
            let batch = batch.to_vec();
            let result = self.run(async {
                let (mut recv, status) = first_content_response(async {
                    let (mut send, recv) = request(&self.connection, GET_UNITS).await?;
                    write_all(&mut send, &(batch.len() as u16).to_be_bytes()).await?;
                    for hash in &batch {
                        write_all(&mut send, hash).await?;
                    }
                    let deadline = tokio::time::Instant::now() + CONTENT_PROGRESS_TIMEOUT;
                    finish(&mut send)?;
                    Ok((recv, deadline))
                })
                .await?;
                match status {
                    OK => {}
                    DENIED => return Err(P2pSyncError::Authentication),
                    _ => return Err(P2pSyncError::Protocol("unit batch read failed")),
                }
                let mut total = 0u64;
                for hash in &batch {
                    match content_progress(read_array::<1>(&mut recv)).await?[0] {
                        OK => {
                            let encryption = read_encryption(&mut recv).await?;
                            let payload = read_content_sized(&mut recv).await?;
                            total += payload.len() as u64;
                            if total > MAX_OBJECT_SIZE_BYTES {
                                return Err(P2pSyncError::Protocol("unit batch exceeds its bound"));
                            }
                            // The consumer opens each unit with the vault's keys and
                            // skips a mismatched one; a single fetch reports it.
                            if let Err(error) = accept(*hash, Some(encryption), &payload) {
                                sink_error = Some(error);
                                return Err(P2pSyncError::Protocol("unit consumer failed"));
                            }
                        }
                        MISSING => {}
                        _ => return Err(P2pSyncError::Protocol("invalid unit batch entry")),
                    }
                }
                content_progress(expect_eof(&mut recv)).await?;
                Ok(())
            });
            if let Some(error) = sink_error {
                return Err(error);
            }
            result.map_err(content_source_error)?;
        }
        Ok(())
    }
}

impl ObjectStore for RemoteObjectStore {
    fn layout(&self) -> ObjectStoreResult<cipherfs::core::index::store_layout::StoreLayout> {
        Ok(Default::default())
    }
    fn limits(&self) -> ObjectStoreLimits {
        ObjectStoreLimits::default()
    }

    /// Peers exchange segment by segment, whatever the local stores do.
    fn index_layout(&self) -> crate::sync::object_store::IndexLayout {
        crate::sync::object_store::IndexLayout::Segments
    }

    fn put(
        &self,
        name: &ObjectName,
        payload: &mut dyn std::io::Read,
    ) -> ObjectStoreResult<PutResult> {
        let bytes = crate::sync::object_store::read_payload(name, payload, self.limits())?;
        let name = name.to_string();
        self.run(async {
            let (mut send, mut recv) = request(&self.connection, PUT).await?;
            write_string(&mut send, &name).await?;
            write_all(&mut send, &(bytes.len() as u64).to_be_bytes()).await?;
            write_all(&mut send, &bytes).await?;
            finish(&mut send)?;
            let status = read_array::<1>(&mut recv).await?[0];
            expect_eof(&mut recv).await?;
            match status {
                OK => Ok(PutResult::Created),
                PRESENT => Ok(PutResult::AlreadyPresent),
                DEFERRED => Ok(PutResult::Deferred),
                IGNORED => Ok(PutResult::Ignored),
                INTEGRITY_FAILED => Err(ObjectStoreError::Integrity.into()),
                DENIED => Err(P2pSyncError::Authentication),
                _ => Err(P2pSyncError::Protocol("segment publication failed")),
            }
        })
    }

    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        let wire_name = name.to_string();
        let payload = self.run(async {
            let (mut send, mut recv) = request(&self.connection, GET).await?;
            write_string(&mut send, &wire_name).await?;
            finish(&mut send)?;
            match read_array::<1>(&mut recv).await?[0] {
                OK => {
                    let payload = read_sized(&mut recv).await?;
                    expect_eof(&mut recv).await?;
                    Ok(Some(payload))
                }
                MISSING => Ok(None),
                DENIED => Err(P2pSyncError::Authentication),
                _ => Err(P2pSyncError::Protocol("object read failed")),
            }
        })?;
        Ok(match payload {
            Some(payload) => verify_fetched(name, payload),
            None => Fetch::NotArrived,
        })
    }

    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        validate_page_size(page_size)?;
        let prefix = prefix.to_owned();
        let after = after.map(str::to_owned);
        self.run(async {
            let (mut send, mut recv) = request(&self.connection, LIST).await?;
            write_string(&mut send, &prefix).await?;
            match &after {
                Some(after) => {
                    write_all(&mut send, &[1]).await?;
                    write_string(&mut send, after).await?;
                }
                None => write_all(&mut send, &[0]).await?,
            }
            write_all(&mut send, &(page_size as u16).to_be_bytes()).await?;
            finish(&mut send)?;
            match read_array::<1>(&mut recv).await?[0] {
                OK => {}
                DENIED => return Err(P2pSyncError::Authentication),
                _ => return Err(P2pSyncError::Protocol("listing failed")),
            }
            let count = u16::from_be_bytes(read_array::<2>(&mut recv).await?) as usize;
            if count > page_size || count > MAX_LIST_PAGE_ENTRIES {
                return Err(P2pSyncError::Protocol("oversized listing page"));
            }
            let mut entries = Vec::with_capacity(count);
            let mut previous = after.clone();
            for _ in 0..count {
                let name = read_string(&mut recv).await?;
                let size_bytes = u64::from_be_bytes(read_array::<8>(&mut recv).await?);
                if previous.as_ref().is_some_and(|previous| name <= *previous)
                    || !name.starts_with(prefix.as_str())
                {
                    return Err(P2pSyncError::Protocol("invalid listing entry"));
                }
                previous = Some(name.clone());
                entries.push(ObjectEntry { name, size_bytes });
            }
            let next_after = match read_array::<1>(&mut recv).await?[0] {
                0 => None,
                1 => Some(read_string(&mut recv).await?),
                _ => return Err(P2pSyncError::Protocol("invalid listing cursor tag")),
            };
            expect_eof(&mut recv).await?;
            Ok(ObjectPage {
                entries,
                next_after,
            })
        })
    }

    fn delete(&self, _name: &ObjectName) -> ObjectStoreResult<()> {
        Err(ObjectStoreError::Unsupported(
            "peers never delete on request",
        ))
    }

    fn carries_content(&self) -> bool {
        false
    }
}

struct PeerCiphertextSource {
    store: RemoteObjectStore,
    source_id: String,
    /// Closes an owned connection when the last reader releases it.
    _connection_guard: Option<ConnectionGuard>,
}

impl PeerCiphertextSource {
    fn is_closed_link(&self) -> bool {
        self.store.cancelled.load(Ordering::Acquire)
            || self.store.connection.close_reason().is_some()
    }
}

fn content_source_error(error: ObjectStoreError) -> cipherfs::core::Error {
    match error {
        ObjectStoreError::Integrity => cipherfs::core::Error::Corrupted(error.to_string()),
        _ => cipherfs::core::Error::ContentUnavailable,
    }
}

impl cipherfs::core::storage::CiphertextSource for PeerCiphertextSource {
    fn fetch_ciphertext(&self, hash_bytes: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
        let hash: [u8; 32] = hash_bytes.try_into().map_err(|_| {
            cipherfs::core::Error::Corrupted("Invalid peer content hash length".into())
        })?;
        Ok(self.fetch_unit(&hash)?.map(|(_, data)| data))
    }

    fn fetch_unit(
        &self,
        hash: &[u8; 32],
    ) -> cipherfs::core::Result<Option<(cipherfs::core::storage::StatedEncryption, Vec<u8>)>> {
        let fetched = blocking(|| self.store.fetch_unit(*hash).map_err(content_source_error))?;
        Ok(fetched.map(|(encryption, data)| (Some(encryption), data)))
    }

    fn fetch_units(&self, hashes: &[[u8; 32]]) -> cipherfs::core::Result<Vec<([u8; 32], Vec<u8>)>> {
        blocking(|| self.store.fetch_units(hashes))
    }

    fn fetch_units_to(
        &self,
        hashes: &[[u8; 32]],
        accept: &mut dyn FnMut(
            [u8; 32],
            cipherfs::core::storage::StatedEncryption,
            &[u8],
        ) -> cipherfs::core::Result<()>,
    ) -> cipherfs::core::Result<()> {
        blocking(|| self.store.fetch_units_to(hashes, accept))
    }

    fn source_id(&self) -> Option<String> {
        Some(self.source_id.clone())
    }

    fn is_closed(&self) -> bool {
        self.is_closed_link()
    }
}

/// Run a peer read from whichever thread a vault read happens on.
fn blocking<T>(fetch: impl FnOnce() -> cipherfs::core::Result<T>) -> cipherfs::core::Result<T> {
    if CORE_BLOCKING_WORKER.with(Cell::get) {
        return fetch();
    }
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(fetch)
        }
        Ok(_) => Err(cipherfs::core::Error::Other(
            "Read peer-backed content from a blocking worker".into(),
        )),
        Err(_) => fetch(),
    }
}

async fn request(connection: &Connection, opcode: u8) -> Result<(SendStream, RecvStream)> {
    let (mut send, recv) = connection
        .open_bi()
        .await
        .map_err(|_| P2pSyncError::Network("request stream failed"))?;
    write_all(&mut send, &[opcode]).await?;
    Ok((send, recv))
}

async fn write_all(send: &mut SendStream, bytes: &[u8]) -> Result<()> {
    send.write_all(bytes)
        .await
        .map_err(|_| P2pSyncError::Network("stream write failed"))
}

fn finish(send: &mut SendStream) -> Result<()> {
    send.finish()
        .map_err(|_| P2pSyncError::Network("stream completion failed"))
}

async fn read_array<const N: usize>(recv: &mut RecvStream) -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    recv.read_exact(&mut bytes)
        .await
        .map_err(|_| P2pSyncError::Network("stream ended before its frame"))?;
    Ok(bytes)
}

async fn read_sized(recv: &mut RecvStream) -> Result<Vec<u8>> {
    let size_bytes = u64::from_be_bytes(read_array::<8>(recv).await?);
    if size_bytes > MAX_OBJECT_SIZE_BYTES {
        return Err(P2pSyncError::Protocol("object exceeds its bound"));
    }
    let size_bytes = usize::try_from(size_bytes)
        .map_err(|_| P2pSyncError::Protocol("object size cannot be represented"))?;
    let mut payload = vec![0u8; size_bytes];
    recv.read_exact(&mut payload)
        .await
        .map_err(|_| P2pSyncError::Network("object transfer interrupted"))?;
    Ok(payload)
}

async fn content_progress<T>(operation: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(CONTENT_PROGRESS_TIMEOUT, operation)
        .await
        .map_err(|_| P2pSyncError::Network("content source made no progress"))?
}

async fn first_content_response(
    setup: impl std::future::Future<Output = Result<(RecvStream, tokio::time::Instant)>>,
) -> Result<(RecvStream, u8)> {
    let (mut recv, deadline) = content_progress(setup).await?;
    // Keep the deadline anchored to request handoff if its blocking worker was
    // delayed before it could start receiving the first response byte.
    let status = tokio::time::timeout_at(deadline, read_array::<1>(&mut recv))
        .await
        .map_err(|_| P2pSyncError::Network("content source made no progress"))??;
    Ok((recv, status[0]))
}

async fn read_encryption(recv: &mut RecvStream) -> Result<UnitEncryption> {
    parse_encryption_frame(&content_progress(read_array::<ENCRYPTION_FRAME_BYTES>(recv)).await?)
}

async fn read_content_sized(recv: &mut RecvStream) -> Result<Vec<u8>> {
    let size_bytes = u64::from_be_bytes(content_progress(read_array::<8>(recv)).await?);
    if size_bytes > MAX_OBJECT_SIZE_BYTES {
        return Err(P2pSyncError::Protocol("object exceeds its bound"));
    }
    let size_bytes = usize::try_from(size_bytes)
        .map_err(|_| P2pSyncError::Protocol("object size cannot be represented"))?;
    let mut payload = vec![0; size_bytes];
    let mut received_bytes = 0;
    while received_bytes < payload.len() {
        let count = content_progress(async {
            recv.read(&mut payload[received_bytes..])
                .await
                .map_err(|_| P2pSyncError::Network("object transfer interrupted"))?
                .ok_or(P2pSyncError::Network("object transfer truncated"))
        })
        .await?;
        received_bytes += count;
    }
    Ok(payload)
}

async fn write_string(send: &mut SendStream, value: &str) -> Result<()> {
    if value.len() > MAX_NAME_BYTES {
        return Err(P2pSyncError::Protocol("object name too long"));
    }
    write_all(send, &(value.len() as u16).to_be_bytes()).await?;
    write_all(send, value.as_bytes()).await
}

async fn read_string(recv: &mut RecvStream) -> Result<String> {
    let length = u16::from_be_bytes(read_array::<2>(recv).await?) as usize;
    if length > MAX_NAME_BYTES {
        return Err(P2pSyncError::Protocol("object name too long"));
    }
    let mut bytes = vec![0u8; length];
    recv.read_exact(&mut bytes)
        .await
        .map_err(|_| P2pSyncError::Network("name interrupted"))?;
    String::from_utf8(bytes).map_err(|_| P2pSyncError::Protocol("invalid object name"))
}

async fn expect_eof(recv: &mut RecvStream) -> Result<()> {
    match recv.read(&mut [0u8; 1]).await {
        Ok(None) => Ok(()),
        _ => Err(P2pSyncError::Protocol(
            "unexpected trailing bytes or interrupted stream",
        )),
    }
}

#[cfg(test)]
#[path = "p2p_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "p2p_artifact_tests.rs"]
mod artifact_tests;

#[path = "p2p_authority_budget.rs"]
mod authority_budget;
