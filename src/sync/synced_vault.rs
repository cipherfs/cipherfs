//! Object-style encrypted storage with optional background peer synchronization.
//!
//! Every operation names an object or an immutable local version. The application
//! never owns a file handle or a shared cursor. Core work runs off the async executor;
//! a successful mutation is durable locally and wakes the background synchronizer.

use crate::sync::credentials::{
    CredentialContext, CredentialError, CredentialProvider, EnvironmentCredentialProvider,
    S3Credentials,
};
use crate::sync::{
    BackgroundPeerStatus, BackgroundSync, BackgroundSyncOptions, NodeAddr, ObjectStore,
    P2pSyncError, SyncEngineError, SyncReport, VaultSyncEngine,
};
use cipherfs::core::storage::LocalContentPolicy;
use cipherfs::core::vault::FileInfo;
use cipherfs::core::{
    ContentFetchReport, DeviceInfo, EntryContinuation, EntryInfo, EntryPage, HistoryContinuation,
    HistoryPage, Holder, Role, TrashEntry, TrashRestoreReport, Vault, VersionId, VersionInfo,
};
use cipherfs::core::{ContentType, StoreId};
use std::path::Path;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, watch};
use zeroize::Zeroizing;

mod durability;
mod sealing;
mod streaming;
pub use durability::DurabilityWaitError;

fn spawn_owned<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let context = cipherfs::core::audit::CapturedAuditContext::capture();
    tokio::spawn(context.scope(future))
}

/// An object operation, storage initialization, or synchronization failed.
#[derive(Debug, thiserror::Error)]
pub enum SyncedVaultError {
    /// Core storage, authentication, or on-demand content access failed.
    #[error(transparent)]
    Core(#[from] cipherfs::core::Error),
    /// Starting or configuring the background peer transport failed.
    #[error(transparent)]
    Sync(#[from] P2pSyncError),
    /// Exchanging segments and content with a store failed.
    #[error(transparent)]
    Store(#[from] SyncEngineError),
    /// Runtime credentials failed with a fixed, secret-free classification.
    #[error(transparent)]
    Credentials(CredentialError),
    /// This client and its clones have been explicitly closed.
    #[error("Encrypted storage is closed")]
    Closed,
    /// This operation needs an enabled background synchronizer.
    #[error("Background synchronization is not enabled")]
    SyncNotEnabled,
    /// Disable the current synchronizer before replacing its options.
    #[error("Background synchronization is already enabled")]
    SyncAlreadyEnabled,
    /// A worker stopped unexpectedly or the local runtime registry was poisoned.
    #[error("Encrypted storage worker stopped unexpectedly")]
    WorkerStopped,
}

impl From<CredentialError> for SyncedVaultError {
    fn from(error: CredentialError) -> Self {
        match error {
            CredentialError::Cancelled => Self::Closed,
            other => Self::Credentials(other),
        }
    }
}

/// Result of an object-style encrypted storage operation.
pub type SyncedVaultResult<T> = std::result::Result<T, SyncedVaultError>;

const MAX_CORE_OPERATIONS: u32 = 16;

struct ClientState {
    credentials: Mutex<CredentialContext>,
    sealed: AtomicBool,
    idle_timeout: Mutex<Option<std::time::Duration>>,
    last_activity: Arc<Mutex<std::time::Instant>>,
    idle_monitor: AtomicBool,
    artifact_limits: cipherfs::core::LogicalArtifactLimits,
    vault: Mutex<Option<Arc<Vault>>>,
    synchronization: Mutex<Option<Arc<BackgroundSync>>>,
    lifecycle: AsyncMutex<()>,
    operations: Arc<Semaphore>,
    active_workers: watch::Sender<usize>,
    closed: AtomicBool,
    closing: watch::Sender<bool>,
}

// Public wrappers share this marker; owned workers retain only ClientState.
// Drop the marker before the wrapper's state field so upgrade is still possible.
struct OwnerLifetime {
    state: Weak<ClientState>,
}

impl Drop for OwnerLifetime {
    fn drop(&mut self) {
        if let Some(state) = self.state.upgrade() {
            let _ = state.close_admission();
            let synchronizer = {
                let mut slot = match state.synchronization.lock() {
                    Ok(slot) => slot,
                    Err(poisoned) => poisoned.into_inner(),
                };
                slot.take()
            };
            // BackgroundSync Drop initiates its existing owned cancellation and
            // drain. Do not run that code under the registry mutex.
            drop(synchronizer);
        }
    }
}

impl Drop for ClientState {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.closing.send_replace(true);
        self.operations.close();
        let context = self
            .credentials
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        context.close();
        let slot = match self.synchronization.get_mut() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        };
        drop(slot.take());
    }
}

struct OperationAdmission {
    permit: Option<OwnedSemaphorePermit>,
    active_workers: watch::Sender<usize>,
    last_activity: Arc<Mutex<std::time::Instant>>,
}

impl Drop for OperationAdmission {
    fn drop(&mut self) {
        drop(self.permit.take());
        *self
            .last_activity
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = std::time::Instant::now();
        self.active_workers.send_modify(|active| *active -= 1);
    }
}

impl ClientState {
    fn close_admission(&self) -> SyncedVaultResult<()> {
        let (registry, poisoned) = match self.vault.lock() {
            Ok(registry) => (registry, false),
            Err(error) => (error.into_inner(), true),
        };
        self.closed.store(true, Ordering::Release);
        self.closing.send_replace(true);
        self.operations.close();
        drop(registry);
        // A custom provider's final Arc destructor may execute application code.
        // CredentialContext close must run outside every client/Core mutex.
        let context = self
            .credentials
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        context.close();
        if poisoned {
            Err(SyncedVaultError::WorkerStopped)
        } else {
            Ok(())
        }
    }

    fn ensure_open(&self) -> SyncedVaultResult<()> {
        if self.closed.load(Ordering::Acquire) {
            Err(SyncedVaultError::Closed)
        } else if self.sealed.load(Ordering::Acquire) {
            Err(cipherfs::core::Error::Sealed.into())
        } else {
            Ok(())
        }
    }

    fn credential_context(&self) -> SyncedVaultResult<CredentialContext> {
        Ok(self
            .credentials
            .lock()
            .map_err(|_| SyncedVaultError::WorkerStopped)?
            .clone())
    }

    fn synchronizer(&self) -> SyncedVaultResult<Arc<BackgroundSync>> {
        self.ensure_open()?;
        self.synchronization
            .lock()
            .map_err(|_| SyncedVaultError::WorkerStopped)?
            .clone()
            .ok_or(SyncedVaultError::SyncNotEnabled)
    }

    fn vault(&self) -> SyncedVaultResult<Arc<Vault>> {
        let vault = self
            .vault
            .lock()
            .map_err(|_| SyncedVaultError::WorkerStopped)?;
        self.ensure_open()?;
        vault.clone().ok_or(SyncedVaultError::Closed)
    }

    fn wake_content(&self) {
        if let Ok(synchronization) = self.synchronization.lock() {
            if let Some(synchronizer) = synchronization.as_ref() {
                synchronizer.wake_content();
            }
        }
    }

    fn notify_change(&self) {
        // Notify from the committing worker, even if its caller cancelled the
        // await. Periodic reconciliation also catches external core mutations.
        if let Ok(synchronization) = self.synchronization.lock() {
            if let Some(synchronizer) = synchronization.as_ref() {
                synchronizer.notify_change();
            }
        }
    }
}

/// A cloneable object API over one encrypted local vault.
///
/// Enable synchronization once and then use `put`, `get`, `get_range`, `delete`,
/// and `list`. Writes acknowledge local durability, not replication to a peer.
/// Offline writes remain available for retry; uncached reads require a reachable
/// content source. Clones share the local vault and one background synchronizer.
/// Explicit `close` closes all clones; dropping the last clone stops its workers.
pub struct SyncedVault {
    owner_lifetime: Arc<OwnerLifetime>,
    state: Arc<ClientState>,
}

impl Clone for SyncedVault {
    fn clone(&self) -> Self {
        Self {
            owner_lifetime: self.owner_lifetime.clone(),
            state: self.state.clone(),
        }
    }
}

impl SyncedVault {
    /// The underlying core vault for operations this API does not wrap,
    /// such as directories, recovery keys and store configuration. Mutations
    /// made through it should be followed by [`SyncedVault::notify_change`].
    pub fn core(&self) -> SyncedVaultResult<Arc<Vault>> {
        self.state.vault()
    }

    /// Wake the background synchronizer after a change made through [`SyncedVault::core`].
    pub fn notify_change(&self) {
        self.state.notify_change();
    }

    /// Wrap an unlocked vault with the ENV default, default artifact budgets
    /// and no synchronization.
    pub fn new(vault: Vault) -> Self {
        Self::new_with_credential_provider(
            vault,
            Arc::new(EnvironmentCredentialProvider),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
    }

    /// Wrap an unlocked vault with a bounded application provider (no ENV
    /// fallback) and one immutable aggregate policy shared by clones. Remote
    /// configuration never selects this budget.
    pub fn new_with_credential_provider(
        vault: Vault,
        provider: Arc<dyn CredentialProvider>,
        limits: cipherfs::core::LogicalArtifactLimits,
    ) -> Self {
        Self::new_with_context(vault, CredentialContext::new(provider), limits)
    }

    fn new_with_context(
        vault: Vault,
        credentials: CredentialContext,
        artifact_limits: cipherfs::core::LogicalArtifactLimits,
    ) -> Self {
        let (closing, _) = watch::channel(false);
        let (active_workers, _) = watch::channel(0);
        let state = Arc::new(ClientState {
            credentials: Mutex::new(credentials),
            sealed: AtomicBool::new(vault.is_sealed()),
            idle_timeout: Mutex::new(None),
            last_activity: Arc::new(Mutex::new(std::time::Instant::now())),
            idle_monitor: AtomicBool::new(false),
            artifact_limits,
            vault: Mutex::new(Some(Arc::new(vault))),
            synchronization: Mutex::new(None),
            lifecycle: AsyncMutex::new(()),
            operations: Arc::new(Semaphore::new(MAX_CORE_OPERATIONS as usize)),
            active_workers,
            closed: AtomicBool::new(false),
            closing,
        });
        Self {
            owner_lifetime: Arc::new(OwnerLifetime {
                state: Arc::downgrade(&state),
            }),
            state,
        }
    }

    /// Create an owner off the executor and return its recovery key once.
    pub async fn create_with_recovery_key(
        path: impl AsRef<Path>,
        password: &str,
    ) -> SyncedVaultResult<(Self, cipherfs::core::RecoveryKey)> {
        let path = path.as_ref().to_owned();
        let password = agent_first_data::secret::SecretString::new(password);
        let (vault, key) = crate::sync::p2p::spawn_core_worker(move || {
            let (vault, key) = Vault::create_with_recovery_key(path, password.expose_secret())?;
            // Returning the key is the last point this process sees the secret.
            vault.confirm_recovery_key_delivered(&key)?;
            vault.publish_factory_policy()?;
            Ok::<_, cipherfs::core::Error>((vault, key))
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)??;
        Ok((Self::new(vault), key))
    }

    /// Create a new encrypted vault using the ENV provider and default budgets.
    pub async fn create(path: impl AsRef<Path>, password: &str) -> SyncedVaultResult<Self> {
        Self::create_with_credential_provider(
            path,
            password,
            Arc::new(EnvironmentCredentialProvider),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
    }

    /// Create off the executor, retaining one provider/context and immutable
    /// local budget for this owner.
    pub async fn create_with_credential_provider(
        path: impl AsRef<Path>,
        password: &str,
        provider: Arc<dyn CredentialProvider>,
        limits: cipherfs::core::LogicalArtifactLimits,
    ) -> SyncedVaultResult<Self> {
        let path = path.as_ref().to_path_buf();
        let password_secret = agent_first_data::secret::SecretString::new(password);
        let vault = crate::sync::p2p::spawn_core_worker(move || {
            let vault = Vault::create(path, password_secret.expose_secret())?;
            vault.publish_factory_policy()?;
            Ok::<_, cipherfs::core::Error>(vault)
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)??;
        Ok(Self::new_with_credential_provider(vault, provider, limits))
    }

    /// Open an existing encrypted vault using the ENV provider and default budgets.
    pub async fn open(path: impl AsRef<Path>, password: &str) -> SyncedVaultResult<Self> {
        Self::open_with_credential_provider(
            path,
            password,
            Arc::new(EnvironmentCredentialProvider),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
    }

    /// Open off the executor with one provider/context and the budget used by
    /// all later transports.
    pub async fn open_with_credential_provider(
        path: impl AsRef<Path>,
        password: &str,
        provider: Arc<dyn CredentialProvider>,
        limits: cipherfs::core::LogicalArtifactLimits,
    ) -> SyncedVaultResult<Self> {
        let path = path.as_ref().to_path_buf();
        let password_secret = agent_first_data::secret::SecretString::new(password);
        let vault = crate::sync::p2p::spawn_core_worker(move || {
            Vault::open(path, password_secret.expose_secret())
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)??;
        Ok(Self::new_with_credential_provider(vault, provider, limits))
    }

    /// Cold recovery join uses one owner context throughout envelope admission,
    /// store exchange and later background/on-demand reads. Secret inputs move
    /// into the blocking worker; no recovery text is serialized or logged.
    pub async fn join_with_recovery_key_with_credential_provider(
        path: impl AsRef<Path>,
        password: &str,
        name: impl Into<String>,
        init_info: cipherfs::core::vault::InitInfo,
        recovery: cipherfs::core::RecoveryKey,
        provider: Arc<dyn CredentialProvider>,
        limits: cipherfs::core::LogicalArtifactLimits,
    ) -> SyncedVaultResult<Self> {
        Self::join_with_recovery_key_with_credential_provider_and_maintenance(
            path,
            password,
            name,
            init_info,
            recovery,
            provider,
            limits,
            crate::sync::StoreMaintenanceOptions::default(),
        )
        .await
    }

    /// Use explicit local maintenance switches during this recovery exchange.
    /// Later background exchanges use their own BackgroundSyncOptions.
    #[allow(clippy::too_many_arguments)]
    pub async fn join_with_recovery_key_with_credential_provider_and_maintenance(
        path: impl AsRef<Path>,
        password: &str,
        name: impl Into<String>,
        init_info: cipherfs::core::vault::InitInfo,
        recovery: cipherfs::core::RecoveryKey,
        provider: Arc<dyn CredentialProvider>,
        limits: cipherfs::core::LogicalArtifactLimits,
        maintenance: crate::sync::StoreMaintenanceOptions,
    ) -> SyncedVaultResult<Self> {
        maintenance.validate().map_err(SyncEngineError::from)?;
        let path = path.as_ref().to_path_buf();
        let password_secret = agent_first_data::secret::SecretString::new(password);
        let name = name.into();
        let context = CredentialContext::new(provider);
        let credentials = context.clone();
        let opened = crate::sync::p2p::spawn_core_worker(move || {
            crate::sync::stores::join_with_recovery_key_with_credential_context_and_maintenance(
                path,
                password_secret.expose_secret(),
                name,
                &init_info,
                &recovery,
                credentials,
                limits,
                maintenance,
            )
        })
        .await;
        match opened {
            Ok(Ok(vault)) => Ok(Self::new_with_context(vault, context, limits)),
            Ok(Err(error)) => {
                context.close();
                Err(error.into())
            }
            Err(_) => {
                context.close();
                Err(SyncedVaultError::WorkerStopped)
            }
        }
    }

    /// Read local policy for a pairing listener/acceptance. Returning a budget
    /// creates no Core lease or network worker.
    pub fn artifact_limits(&self) -> SyncedVaultResult<cipherfs::core::LogicalArtifactLimits> {
        self.state.ensure_open()?;
        Ok(self.state.artifact_limits)
    }

    /// Rust transport helper: cloned handle, not credential values. All owning
    /// configured/deferred/scoped stores must reuse this exact owner context.
    pub fn credential_context(&self) -> SyncedVaultResult<CredentialContext> {
        self.state.ensure_open()?;
        self.state.credential_context()
    }

    /// Replace only the application fallback; owned store overrides stay explicit.
    /// No provider callback runs here. Wakes both exchange and content retries.
    pub fn set_credential_provider(
        &self,
        provider: Arc<dyn CredentialProvider>,
    ) -> SyncedVaultResult<()> {
        self.state.ensure_open()?;
        self.state.credential_context()?.set_provider(provider)?;
        self.state.ensure_open()?;
        self.state.notify_change();
        self.state.wake_content();
        Ok(())
    }

    /// Set transient credentials for a currently configured S3 store and its
    /// complete location. Core locks are released before the context is mutated.
    pub async fn set_s3_credentials(
        &self,
        store_id: StoreId,
        credentials: S3Credentials,
    ) -> SyncedVaultResult<()> {
        self.credential_operation(true, move |vault, context| {
            let location = crate::sync::stores::configured_s3_location(vault, store_id)?;
            context.set_s3_credentials(store_id, location, credentials)?;
            Ok(())
        })
        .await
    }

    /// Clear a currently configured S3 store's owned override.
    pub async fn clear_s3_credentials(&self, store_id: StoreId) -> SyncedVaultResult<bool> {
        self.credential_operation(true, move |vault, context| {
            crate::sync::stores::configured_s3_location(vault, store_id)?;
            Ok(context.clear_s3_credentials(store_id)?)
        })
        .await
    }

    /// Clear all owned overrides, including entries for stores since removed.
    pub async fn clear_s3_credentials_all(&self) -> SyncedVaultResult<usize> {
        self.credential_operation(true, |_, context| Ok(context.clear_s3_credentials_all()?))
            .await
    }

    #[cfg(feature = "webdav")]
    pub async fn add_webdav_store(
        &self,
        endpoint_url: String,
        credentials: crate::sync::WebDavCredentials,
    ) -> SyncedVaultResult<StoreId> {
        self.credential_operation(true, move |vault, context| {
            Ok(crate::sync::add_webdav_store_with_credentials(
                vault,
                context.clone(),
                endpoint_url,
                credentials,
            )?)
        })
        .await
    }
    #[cfg(feature = "webdav")]
    pub async fn set_webdav_credentials(
        &self,
        store_id: StoreId,
        credentials: crate::sync::WebDavCredentials,
    ) -> SyncedVaultResult<()> {
        self.credential_operation(true, move |vault, context| {
            let location = crate::sync::configured_webdav_location(vault, store_id)?;
            context.set_webdav_credentials(store_id, location, credentials)?;
            Ok(())
        })
        .await
    }
    #[cfg(feature = "webdav")]
    pub async fn clear_webdav_credentials(&self, store_id: StoreId) -> SyncedVaultResult<bool> {
        self.credential_operation(true, move |vault, context| {
            crate::sync::configured_webdav_location(vault, store_id)?;
            Ok(context.clear_webdav_credentials(store_id)?)
        })
        .await
    }
    #[cfg(feature = "webdav")]
    pub async fn clear_webdav_credentials_all(&self) -> SyncedVaultResult<usize> {
        self.credential_operation(true, |_, context| {
            Ok(context.clear_webdav_credentials_all()?)
        })
        .await
    }

    /// Open the configured background set under operation admission and outside
    /// the executor. Every open and deferred retry retains this owner context.
    pub async fn configured_background_stores(
        &self,
    ) -> SyncedVaultResult<Vec<crate::sync::StoreTarget>> {
        self.credential_operation(false, |vault, context| {
            Ok(
                crate::sync::stores::configured_background_stores_with_credential_context(
                    vault,
                    context.clone(),
                )?,
            )
        })
        .await
    }

    /// Verify and query audit streams from every configured store and local spool.
    pub async fn query_audit(
        &self,
        query: cipherfs::core::audit::AuditQuery,
    ) -> SyncedVaultResult<cipherfs::core::audit::AuditQueryPage> {
        self.credential_operation(false, move |vault, context| {
            let stores = crate::sync::stores::configured_background_stores_with_credential_context(
                vault,
                context.clone(),
            )?;
            Ok(crate::sync::query_audit(vault, &stores, query)?)
        })
        .await
    }

    /// Explicit independent audit cleanup using the selected configured credentials.
    pub async fn cleanup_audit(
        &self,
        store_id: StoreId,
        device_id: cipherfs::core::DeviceId,
        limit_count: usize,
    ) -> SyncedVaultResult<crate::sync::AuditCleanupReport> {
        self.credential_operation(false, move |vault, context| {
            let config = vault
                .stores()?
                .into_iter()
                .find(|s| s.id == store_id)
                .ok_or_else(|| {
                    cipherfs::core::Error::InvalidConfig("Unknown audit cleanup store".into())
                })?;
            let store = crate::sync::stores::open_store_for_vault_with_credential_context(
                vault,
                &config.location,
                Some(store_id),
                context.clone(),
            )
            .map_err(crate::sync::SyncEngineError::from)?;
            Ok(crate::sync::cleanup_audit(
                vault,
                store.as_ref(),
                store_id,
                device_id,
                limit_count,
            )?)
        })
        .await
    }

    /// Publish an explicitly approved device enrollment and return its sealed bundle.
    pub async fn enroll_device(
        &self,
        request: cipherfs::core::vault::EnrollmentRequest,
    ) -> SyncedVaultResult<cipherfs::core::vault::EnrollmentBundle> {
        self.core_operation(true, move |vault| vault.enroll_device(&request))
            .await
    }

    /// Start serving this vault and automatically synchronize with the
    /// configured peers and stores (`options.stores`; see
    /// `cipherfs::sync::configured_stores`). Peers may also be added later
    /// with `add_sync_peer`; no object operation requires an explicit
    /// synchronize call. Initialization is cancellation-safe.
    pub async fn enable_sync(&self, options: BackgroundSyncOptions) -> SyncedVaultResult<()> {
        self.state.ensure_open()?;
        let state = self.state.clone();
        spawn_owned(async move {
            let _lifecycle = state.lifecycle.lock().await;
            state.ensure_open()?;
            if state
                .synchronization
                .lock()
                .map_err(|_| SyncedVaultError::WorkerStopped)?
                .is_some()
            {
                return Err(SyncedVaultError::SyncAlreadyEnabled);
            }
            let synchronizer = Arc::new(
                BackgroundSync::start(state.vault()?, options, state.artifact_limits).await?,
            );
            if let Err(error) = state.ensure_open() {
                let _ = synchronizer.shutdown().await;
                return Err(error);
            }
            *state
                .synchronization
                .lock()
                .map_err(|_| SyncedVaultError::WorkerStopped)? = Some(synchronizer);
            Ok(())
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)?
    }

    /// Get the local node address for configuring another application's peer.
    pub async fn sync_addr(&self) -> SyncedVaultResult<NodeAddr> {
        Ok(self.state.synchronizer()?.node_addr().await?)
    }

    /// Add or update a peer route and start automatic bidirectional synchronization.
    pub async fn add_sync_peer(&self, peer: NodeAddr) -> SyncedVaultResult<()> {
        Ok(self.state.synchronizer()?.add_peer(peer).await?)
    }

    /// Inspect background progress and classified failures without exposing secrets.
    pub async fn sync_status(&self) -> SyncedVaultResult<Vec<BackgroundPeerStatus>> {
        Ok(self.state.synchronizer()?.status().await)
    }

    /// Status of each configured store loop.
    pub async fn store_status(&self) -> SyncedVaultResult<Vec<crate::sync::BackgroundStoreStatus>> {
        Ok(self.state.synchronizer()?.store_status())
    }

    /// Stop serving and synchronizing while keeping local object operations enabled.
    /// The owned shutdown job finishes even when the caller cancels its await.
    pub async fn disable_sync(&self) -> SyncedVaultResult<()> {
        self.state.ensure_open()?;
        let state = self.state.clone();
        spawn_owned(async move {
            let _lifecycle = state.lifecycle.lock().await;
            state.ensure_open()?;
            let synchronizer = state
                .synchronization
                .lock()
                .map_err(|_| SyncedVaultError::WorkerStopped)?
                .take();
            if let Some(synchronizer) = synchronizer {
                synchronizer.shutdown().await?;
            }
            Ok(())
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)?
    }

    /// Exchange segments and content with a store once, fetch the content
    /// this device should hold, and keep the store as a content source.
    /// A Full uploads content only to a store the vault has configured
    /// (`Vault::add_store`); for any other store it keeps no preparation.
    pub async fn synchronize_store(
        &self,
        store: Arc<dyn ObjectStore>,
    ) -> SyncedVaultResult<SyncReport> {
        self.synchronize_store_with_maintenance(
            store,
            crate::sync::StoreMaintenanceOptions::default(),
        )
        .await
    }

    /// One explicit exchange with local maintenance opt-ins, shared by no other owner.
    pub async fn synchronize_store_with_maintenance(
        &self,
        store: Arc<dyn ObjectStore>,
        maintenance: crate::sync::StoreMaintenanceOptions,
    ) -> SyncedVaultResult<SyncReport> {
        maintenance.validate().map_err(SyncEngineError::from)?;
        let admission = self.admit_operation().await?;
        let state = self.state.clone();
        crate::sync::p2p::spawn_core_worker(move || {
            let _admission = admission;
            let vault = state.vault()?;
            crate::sync::register_store_content_source(&vault, Arc::clone(&store))?;
            let report = VaultSyncEngine::new(&vault, store.as_ref())
                .with_publication_barrier(true)
                .with_maintenance_options(maintenance)
                .with_logical_artifact_limits(state.artifact_limits)
                .synchronize()?;
            if report.applied_segments > 0 {
                state.notify_change();
            }
            if let Err(_error) = vault.fetch_missing_content() {
                tracing::debug!(
                    error_code = "content_fetch_failed",
                    "Content fetch after a store exchange failed"
                );
            }
            Ok(report)
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)?
    }

    /// Atomically replace an object's complete contents; the old contents stay in history.
    /// Success means the new contents are durable locally; background replication
    /// follows independently. Cancellation before the input reaches EOF leaves
    /// the old contents visible; a commit after EOF may finish independently.
    pub async fn put(
        &self,
        key: &str,
        data: impl AsRef<[u8]>,
        content_type: ContentType,
    ) -> SyncedVaultResult<()> {
        self.put_from_reader(key, data.as_ref(), content_type).await
    }

    /// Read and authenticate an object's complete contents, fetching missing units on demand.
    pub async fn get(&self, key: &str) -> SyncedVaultResult<Vec<u8>> {
        let mut data_bytes = Vec::new();
        self.get_to_writer(key, &mut data_bytes).await?;
        Ok(data_bytes)
    }

    /// Read an explicit byte range from one consistent object snapshot, clipped at EOF.
    /// Only intersecting content units are fetched. No cursor survives this call.
    pub async fn get_range(
        &self,
        key: &str,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> SyncedVaultResult<Vec<u8>> {
        let mut data_bytes = Vec::new();
        self.get_range_to_writer(key, offset_bytes, length_bytes, &mut data_bytes)
            .await?;
        Ok(data_bytes)
    }

    /// Read object metadata and conflict heads without downloading contents.
    pub async fn head(&self, key: &str) -> SyncedVaultResult<FileInfo> {
        let key = key.to_owned();
        self.core_operation(false, move |vault| vault.head(&key))
            .await
    }

    /// List objects with a literal key prefix, without downloading bodies.
    /// Each entry reports its conflict count.
    pub async fn list(&self, prefix: &str) -> SyncedVaultResult<Vec<EntryInfo>> {
        let prefix = prefix.to_owned();
        self.core_operation(false, move |vault| vault.list_file_entries(&prefix))
            .await
    }

    /// A bounded current-view page of objects with a literal key prefix.
    /// Uses Core list_file_entries_page semantics and limit (1..=1024).
    /// The owned continuation retains no vault or database handle.
    pub async fn list_page(
        &self,
        prefix: &str,
        limit: usize,
        continuation: Option<EntryContinuation>,
    ) -> SyncedVaultResult<EntryPage> {
        let prefix = prefix.to_owned();
        self.core_operation(false, move |vault| {
            vault.list_file_entries_page(&prefix, limit, continuation.as_ref())
        })
        .await
    }

    /// Delete an object; its versions stay in the shared history and trash.
    /// A missing object is already deleted and succeeds.
    pub async fn delete(&self, key: &str) -> SyncedVaultResult<()> {
        let key = key.to_owned();
        self.core_operation(true, move |vault| match vault.delete_file(&key) {
            Err(cipherfs::core::Error::NotFound(_)) => Ok(()),
            result => result,
        })
        .await
    }

    /// Copy content references without downloading the source body.
    /// An existing destination gets a new version.
    pub async fn copy(&self, source: &str, destination: &str) -> SyncedVaultResult<()> {
        let source = source.to_owned();
        let destination = destination.to_owned();
        self.core_operation(true, move |vault| vault.copy_file(&source, &destination))
            .await
    }

    /// Every version of an object, newest first.
    pub async fn history(&self, key: &str) -> SyncedVaultResult<Vec<VersionInfo>> {
        let key = key.to_owned();
        self.core_operation(false, move |vault| vault.file_history(&key))
            .await
    }

    /// A bounded current-view page of history, newest first, with Core
    /// file_history_page semantics. Path reuse by another FileId fails.
    /// The continuation retains no resources between calls or across close.
    pub async fn history_page(
        &self,
        key: &str,
        limit: usize,
        continuation: Option<HistoryContinuation>,
    ) -> SyncedVaultResult<HistoryPage> {
        let key = key.to_owned();
        self.core_operation(false, move |vault| {
            vault.file_history_page(&key, limit, continuation.as_ref())
        })
        .await
    }

    /// Read one version without changing the current object.
    pub async fn read_version(&self, version: &VersionId) -> SyncedVaultResult<Vec<u8>> {
        let version = *version;
        self.core_operation(false, move |vault| {
            let mut data_bytes = Vec::new();
            vault.read_version_to_writer(&version, &mut data_bytes)?;
            Ok(data_bytes)
        })
        .await
    }

    /// Restore a version as a new synchronized version of its object.
    pub async fn restore_version(&self, version: &VersionId) -> SyncedVaultResult<VersionId> {
        let version = *version;
        self.core_operation(true, move |vault| vault.restore_version(&version))
            .await
    }

    /// Deleted objects below a prefix, collapsed by their next path component.
    pub async fn list_trash(&self, prefix: &str) -> SyncedVaultResult<Vec<TrashEntry>> {
        let prefix = prefix.to_owned();
        self.core_operation(false, move |vault| vault.list_trash(&prefix))
            .await
    }

    /// Restore every deleted object at or below a prefix.
    pub async fn restore_trash(&self, prefix: &str) -> SyncedVaultResult<TrashRestoreReport> {
        let prefix = prefix.to_owned();
        self.core_operation(true, move |vault| vault.restore_trash_prefix(&prefix))
            .await
    }

    /// This device's exact file pins and bounded heat-prefetch settings.
    pub async fn server_cache_policy(
        &self,
    ) -> SyncedVaultResult<cipherfs::core::ServerCachePolicy> {
        self.core_operation(false, Vault::server_cache_policy).await
    }
    /// Persist this device's server cache choices and wake content fetching.
    pub async fn set_server_cache_policy(
        &self,
        policy: cipherfs::core::ServerCachePolicy,
    ) -> SyncedVaultResult<()> {
        self.core_operation(false, move |vault| vault.set_server_cache_policy(&policy))
            .await
    }
    /// Retain the current content of this identity across later moves and writes.
    pub async fn pin_file(&self, file: cipherfs::core::FileId) -> SyncedVaultResult<()> {
        self.core_operation(false, move |vault| vault.pin_file(&file))
            .await
    }
    /// Remove one exact file pin; missing or stale pins return false.
    pub async fn unpin_file(&self, file: cipherfs::core::FileId) -> SyncedVaultResult<bool> {
        self.core_operation(false, move |vault| vault.unpin_file(&file))
            .await
    }

    /// This device's pinned directories and read-cache budget.
    pub async fn local_content_policy(&self) -> SyncedVaultResult<LocalContentPolicy> {
        self.core_operation(false, Vault::local_content_policy)
            .await
    }

    /// Replace local content choices and wake the content task.
    pub async fn set_local_content_policy(
        &self,
        policy: &LocalContentPolicy,
    ) -> SyncedVaultResult<()> {
        let policy = policy.clone();
        self.core_operation(false, move |vault| vault.set_local_content_policy(&policy))
            .await?;
        self.state.wake_content();
        Ok(())
    }

    /// This device's content role.
    pub async fn role(&self) -> SyncedVaultResult<Role> {
        self.core_operation(false, Vault::role).await
    }

    /// Change this device's role; publishes a `MemberUpdate`.
    pub async fn set_role(&self, role: Role) -> SyncedVaultResult<()> {
        self.core_operation(true, move |vault| vault.set_role(role))
            .await?;
        self.state.wake_content();
        Ok(())
    }

    /// Members with their roles and published positions.
    pub async fn list_devices(&self) -> SyncedVaultResult<Vec<DeviceInfo>> {
        self.core_operation(false, Vault::list_devices).await
    }

    /// Versions whose content only this device holds.
    pub async fn only_local_versions(&self) -> SyncedVaultResult<Vec<VersionId>> {
        self.core_operation(false, Vault::only_local_versions).await
    }

    /// Devices and stores holding a version's content.
    pub async fn version_availability(
        &self,
        version: &VersionId,
    ) -> SyncedVaultResult<Vec<Holder>> {
        let version = *version;
        self.core_operation(false, move |vault| vault.version_availability(&version))
            .await
    }

    /// Fetch the content this device should hold now, from every source.
    pub async fn fetch_content(&self) -> SyncedVaultResult<ContentFetchReport> {
        self.core_operation(false, Vault::fetch_missing_content)
            .await
    }

    /// Publish a recovery management claim and wake synchronization.
    pub async fn recovery_claim(&self) -> SyncedVaultResult<cipherfs::core::index::SegmentRef> {
        self.core_operation(true, Vault::recovery_claim).await
    }

    /// Authenticated recovery notices and local decisions.
    pub async fn recovery_claims(
        &self,
    ) -> SyncedVaultResult<Vec<cipherfs::core::RecoveryClaimInfo>> {
        self.core_operation(false, Vault::recovery_claims).await
    }

    /// Locally accept a claim and resume synchronization.
    pub async fn accept_recovery_claim(
        &self,
        claim: &cipherfs::core::index::SegmentRef,
    ) -> SyncedVaultResult<()> {
        let claim = *claim;
        self.core_operation(true, move |vault| vault.accept_recovery_claim(&claim))
            .await
    }

    /// Explicitly veto a claim before adopting its activation.
    pub async fn object_recovery_claim(
        &self,
        claim: &cipherfs::core::index::SegmentRef,
    ) -> SyncedVaultResult<()> {
        let claim = *claim;
        self.core_operation(true, move |vault| vault.object_recovery_claim(&claim))
            .await
    }

    /// Activate this device's due claim.
    pub async fn activate_recovery_claim(&self) -> SyncedVaultResult<bool> {
        self.core_operation(true, Vault::activate_recovery_claim)
            .await
    }

    /// Configure unattended acceptance; false means warn and wait.
    pub async fn set_recovery_auto_accept(&self, enabled: bool) -> SyncedVaultResult<()> {
        self.core_operation(true, move |vault| vault.set_recovery_auto_accept(enabled))
            .await
    }

    /// Read the shared management policy.
    pub async fn vault_policy(&self) -> SyncedVaultResult<cipherfs::core::VaultPolicy> {
        self.core_operation(false, Vault::vault_policy).await
    }

    /// Publish the shared management policy and wake background synchronization.
    pub async fn set_vault_policy(
        &self,
        policy: cipherfs::core::VaultPolicy,
    ) -> SyncedVaultResult<()> {
        self.core_operation(true, move |vault| vault.set_vault_policy(policy))
            .await
    }

    /// Stop background work and lock this local vault, including all client clones.
    /// Shutdown completes in an owned task even if the awaiting caller is cancelled.
    pub async fn close(&self) -> SyncedVaultResult<()> {
        // Revoke credential admission immediately, before awaiting shutdown.
        // This includes all closed client clones and held configured sources.
        self.state.close_admission()?;
        let state = self.state.clone();
        spawn_owned(async move {
            let _lifecycle = state.lifecycle.lock().await;
            let synchronizer = state
                .synchronization
                .lock()
                .map_err(|_| SyncedVaultError::WorkerStopped)?
                .take();
            let sync_result = match synchronizer {
                Some(synchronizer) => synchronizer
                    .shutdown()
                    .await
                    .map_err(SyncedVaultError::from),
                None => Ok(()),
            };
            // Source shutdown wakes blocked peer reads. Await all admitted core
            // workers, including workers whose callers cancelled their awaits,
            // before releasing the database owner.
            // A queued, unpolled semaphore acquisition may reserve permits
            // without owning a worker. Count actual admissions rather than
            // waiting for those caller-owned acquisitions to be dropped.
            let mut active = state.active_workers.subscribe();
            while *active.borrow_and_update() != 0 {
                active
                    .changed()
                    .await
                    .map_err(|_| SyncedVaultError::WorkerStopped)?;
            }
            // Closed client clones must not retain an unusable database handle.
            // Existing core workers hold their own Arc until their operation ends.
            let vault = state
                .vault
                .lock()
                .map_err(|_| SyncedVaultError::WorkerStopped)?
                .take();
            if let Some(vault) = vault {
                crate::sync::p2p::spawn_core_worker(move || {
                    vault.as_ref().clone().close_after_streaming_writes()
                })
                .await
                .map_err(|_| SyncedVaultError::WorkerStopped)??;
            }
            sync_result
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)?
    }

    async fn credential_operation<T: Send + 'static>(
        &self,
        changes_credentials: bool,
        operation: impl FnOnce(&Vault, &CredentialContext) -> SyncedVaultResult<T> + Send + 'static,
    ) -> SyncedVaultResult<T> {
        let admission = self.admit_operation().await?;
        let state = self.state.clone();
        crate::sync::p2p::spawn_core_worker(move || {
            let _admission = admission;
            let vault = state.vault()?;
            let context = state.credential_context()?;
            let value = operation(&vault, &context)?;
            state.ensure_open()?;
            if changes_credentials {
                state.notify_change();
                state.wake_content();
            }
            Ok(value)
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)?
    }

    async fn core_operation<T: Send + 'static>(
        &self,
        changes_index: bool,
        operation: impl FnOnce(&Vault) -> cipherfs::core::Result<T> + Send + 'static,
    ) -> SyncedVaultResult<T> {
        let admission = self.admit_operation().await?;
        let state = self.state.clone();
        crate::sync::p2p::spawn_core_worker(move || {
            let _admission = admission;
            let vault = state.vault()?;
            let value = operation(&vault)?;
            if changes_index {
                state.notify_change();
            }
            Ok(value)
        })
        .await
        .map_err(|_| SyncedVaultError::WorkerStopped)?
    }

    async fn admit_operation(&self) -> SyncedVaultResult<OperationAdmission> {
        self.state.ensure_open()?;
        let mut closing = self.state.closing.subscribe();
        let permit = tokio::select! {
            biased;
            _ = closing.wait_for(|closed| *closed) => return Err(SyncedVaultError::Closed),
            permit = self.state.operations.clone().acquire_owned() => {
                permit.map_err(|_| SyncedVaultError::WorkerStopped)?
            }
        };
        let _registry = self
            .state
            .vault
            .lock()
            .map_err(|_| SyncedVaultError::WorkerStopped)?;
        self.state.ensure_open()?;
        *self
            .state
            .last_activity
            .lock()
            .map_err(|_| SyncedVaultError::WorkerStopped)? = std::time::Instant::now();
        self.state.active_workers.send_modify(|active| *active += 1);
        Ok(OperationAdmission {
            permit: Some(permit),
            active_workers: self.state.active_workers.clone(),
            last_activity: self.state.last_activity.clone(),
        })
    }
}

#[cfg(test)]
#[path = "synced_vault_tests.rs"]
mod tests;
