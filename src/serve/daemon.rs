//! Configured vault owners, operational status and bounded TCP/TLS listeners.

mod tcp;

#[cfg(feature = "sync")]
pub use crate::serve::auth::sealing::AutoUnsealConfig;

use crate::serve::{AppState, auth};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Local configuration contains references, never password values.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeConfig {
    pub vaults: Vec<VaultConfig>,
    #[serde(default)]
    pub listeners: Vec<ListenerConfig>,
    #[cfg(feature = "s3-gateway")]
    #[serde(default)]
    pub s3_gateway: Option<crate::serve::s3_gateway::GatewayConfig>,
    #[cfg(feature = "sync")]
    #[serde(default)]
    pub secret_sources:
        std::collections::BTreeMap<String, cipherfs::sync::credential_sources::SecretSourceConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    pub name: String,
    pub vault_path: PathBuf,
    /// Dedicated Full storage layout used when explicitly initializing this vault.
    #[serde(default)]
    pub full_storage: Option<FullStorageConfig>,
    /// Explicit environment password source; read fresh on every startup retry.
    #[serde(default)]
    pub unlock_source_ref: Option<String>,
    #[cfg(feature = "sync")]
    #[serde(default)]
    pub auto_unseal: Option<AutoUnsealConfig>,
    #[cfg(feature = "sync")]
    #[serde(default)]
    pub credential_bindings: Vec<cipherfs::sync::credential_sources::CredentialBindingConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullStorageConfig {
    pub volume_paths: Vec<PathBuf>,
    pub copies_count: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub listen_address: SocketAddr,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub certificate_path: PathBuf,
    pub private_key_path: PathBuf,
}

impl ServeConfig {
    /// Programmatic HTTP-only configuration, independent of feature unification.
    pub fn new(vaults: Vec<VaultConfig>, listeners: Vec<ListenerConfig>) -> Self {
        Self {
            vaults,
            listeners,
            #[cfg(feature = "sync")]
            secret_sources: Default::default(),
            #[cfg(feature = "s3-gateway")]
            s3_gateway: None,
        }
    }

    /// Bound parsing before opening any vault or listener. Errors never echo input.
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let config: Self = cipherfs::configuration::read(path, "serve")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.vaults.is_empty() && self.vaults.len() <= 128,
            "Configure 1 to 128 vaults"
        );
        anyhow::ensure!(self.listeners.len() <= 16, "Configure at most 16 listeners");
        let mut names = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for vault in &self.vaults {
            anyhow::ensure!(
                !vault.name.is_empty()
                    && vault.name.len() <= 64
                    && vault
                        .name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')),
                "Vault names must contain 1 to 64 ASCII letters, digits, underscores or hyphens"
            );
            anyhow::ensure!(names.insert(&vault.name), "Duplicate vault name");
            anyhow::ensure!(
                vault.vault_path.is_absolute(),
                "Vault paths must be absolute"
            );
            let path = std::fs::canonicalize(&vault.vault_path)
                .unwrap_or_else(|_| vault.vault_path.clone());
            anyhow::ensure!(paths.insert(path), "Duplicate vault path");
            if let Some(storage) = &vault.full_storage {
                cipherfs::core::storage::StoreLocation::Volumes {
                    volumes: storage
                        .volume_paths
                        .iter()
                        .cloned()
                        .map(cipherfs::core::storage::VolumeConfig::new)
                        .collect(),
                    copies: storage.copies_count,
                }
                .validate_volumes()?;
            }
            #[cfg(feature = "sync")]
            if let Some(source) = &vault.auto_unseal {
                anyhow::ensure!(
                    vault.unlock_source_ref.is_none(),
                    "Choose one auto-unseal source"
                );
                let reference = match source {
                    AutoUnsealConfig::Password { credential_ref } => credential_ref,
                    AutoUnsealConfig::Key {
                        source_id,
                        credential_ref,
                    } => {
                        anyhow::ensure!(
                            !source_id.is_empty()
                                && source_id.len() <= 64
                                && source_id.bytes().all(|byte| byte.is_ascii_alphanumeric()
                                    || matches!(byte, b'_' | b'-')),
                            "Invalid unlock wrap source identity"
                        );
                        credential_ref
                    }
                };
                reference
                    .validate()
                    .map_err(|_| anyhow::anyhow!("Invalid auto-unseal reference"))?;
                anyhow::ensure!(
                    self.secret_sources.contains_key(&reference.source),
                    "Unknown auto-unseal source"
                );
            }
            if let Some(source) = &vault.unlock_source_ref {
                let name = source.strip_prefix("env:").unwrap_or("");
                anyhow::ensure!(
                    !name.is_empty()
                        && name.len() <= 256
                        && name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
                    "Unlock source must be an explicit env:NAME reference"
                );
            }
        }
        for listener in &self.listeners {
            anyhow::ensure!(
                listener.listen_address.ip().is_loopback() || listener.tls.is_some(),
                "Non-loopback listeners require TLS"
            );
            if let Some(tls) = &listener.tls {
                anyhow::ensure!(
                    tls.certificate_path.is_absolute() && tls.private_key_path.is_absolute(),
                    "TLS file paths must be absolute"
                );
            }
        }
        #[cfg(feature = "s3-gateway")]
        if let Some(s3) = &self.s3_gateway {
            s3.validate(self)?;
        }
        Ok(())
    }
}

/// All listeners and local endpoints belong to one explicitly drained lifetime.
pub struct Daemon {
    states: Vec<(String, AppState)>,
    listeners: Vec<tcp::Listener>,
    #[cfg(feature = "s3-gateway")]
    s3: Option<(tcp::Listener, crate::serve::s3_gateway::Gateway, Router)>,
    auto_stop: tokio::sync::watch::Sender<bool>,
    auto_tasks: tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.auto_stop.send_replace(true);
    }
}

#[derive(Default, Serialize)]
pub struct Health {
    pub status: &'static str,
    pub work_counters: cipherfs::core::work_metrics::WorkCounters,
    pub sealed: bool,
    pub vaults_count: usize,
    pub sealed_count: usize,
    pub audit_unavailable_count: usize,
    pub audit_pending_count: usize,
    pub recovery_pending_count: usize,
    pub staged_bytes: u64,
    /// Process-lifetime Directory backend DELETE attempts, including failures.
    #[cfg(feature = "sync")]
    pub directory_delete_attempts_count: u64,
    /// Background store targets whose latest exchange failed; uploads to
    /// them are not progressing while local writes still succeed. Always 0
    /// when built without the `sync` feature.
    pub store_sync_failing_count: usize,
}

impl Daemon {
    pub async fn start(
        config: ServeConfig,
        options: cipherfs::core::LocalArtifactOptions,
    ) -> anyhow::Result<Self> {
        Self::start_with_mounts(config, options, Vec::new()).await
    }

    pub async fn start_with_mounts(
        config: ServeConfig,
        options: cipherfs::core::LocalArtifactOptions,
        mounts: Vec<Arc<dyn crate::serve::owner_mount::OwnerMountService>>,
    ) -> anyhow::Result<Self> {
        config.validate()?;
        anyhow::ensure!(
            mounts.is_empty() || mounts.len() == config.vaults.len(),
            "Provide one mount service per vault"
        );
        // Validate certificates and bind every address before acquiring a vault.
        let mut listeners = Vec::new();
        for listener in config.listeners {
            listeners.push(tcp::Listener::bind(listener).await?);
        }
        #[cfg(feature = "s3-gateway")]
        let s3_listener = if let Some(s3) = &config.s3_gateway {
            Some(
                tcp::Listener::bind(ListenerConfig {
                    listen_address: s3.listen_address,
                    tls: s3.tls.clone(),
                })
                .await?,
            )
        } else {
            None
        };
        #[cfg(feature = "sync")]
        let sources = Arc::new(
            cipherfs::sync::credential_sources::SecretSourceRegistry::from_config(
                &config.secret_sources,
                &config
                    .vaults
                    .iter()
                    .map(|vault| vault.vault_path.clone())
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| anyhow::anyhow!("Invalid credential source configuration"))?,
        );
        let mut states: Vec<_> = config
            .vaults
            .iter()
            .map(|vault| {
                #[cfg(feature = "sync")]
                let mut state = if vault.credential_bindings.is_empty() && config.secret_sources.is_empty() {
                    AppState::new_with_options(vault.vault_path.clone(), options)
                } else {
                    let provider = cipherfs::sync::credential_sources::ReferencedCredentialProvider::from_bindings(sources.clone(), &vault.credential_bindings)
                        .map_err(|_| anyhow::anyhow!("Invalid credential binding configuration"))?;
                    AppState::new_with_provider_and_options(vault.vault_path.clone(), Arc::new(provider), options)
                };
                #[cfg(feature = "sync")]
                if let Some(config) = &vault.auto_unseal {
                    state.local_api.unlock = Some(Arc::new(crate::serve::auth::sealing::ConfiguredUnlock {
                        sources: sources.clone(), config: config.clone(),
                    }));
                }
                #[cfg(not(feature = "sync"))]
                let mut state = AppState::new_with_options(vault.vault_path.clone(), options);
                state.local_api.audit_daemon = true;
                Ok::<_, anyhow::Error>((
                    vault.name.clone(),
                    state,
                ))
            })
            .collect::<anyhow::Result<_>>()?;
        for ((_, state), service) in states.iter_mut().zip(mounts) {
            state.local_api.set_mount_service(service);
        }
        let (auto_stop, _) = tokio::sync::watch::channel(false);
        #[cfg(feature = "s3-gateway")]
        let s3 = config
            .s3_gateway
            .as_ref()
            .zip(s3_listener)
            .map(|(config, listener)| {
                let gateway =
                    crate::serve::s3_gateway::Gateway::new(config, &states, sources.clone());
                let router = gateway.router(config)?;
                Ok::<_, anyhow::Error>((listener, gateway, router))
            })
            .transpose()?;
        let daemon = Self {
            #[cfg(feature = "s3-gateway")]
            s3,
            states,
            listeners,
            auto_stop,
            auto_tasks: Default::default(),
        };
        for (_, state) in &daemon.states {
            if let Err(error) = crate::serve::auth::sealing::start_sealed_owner(state).await {
                let _ = daemon.shutdown().await;
                return Err(error.into());
            }
        }
        for (config, (_, state)) in config.vaults.into_iter().zip(&daemon.states) {
            #[cfg(feature = "sync")]
            let configured = state.local_api.unlock.is_some();
            #[cfg(not(feature = "sync"))]
            let configured = false;
            if config.unlock_source_ref.is_some() || configured {
                let state = state.clone();
                let signal = daemon.auto_stop.subscribe();
                daemon
                    .auto_tasks
                    .lock()
                    .await
                    .push(tokio::spawn(retry_unseal(
                        state,
                        config.unlock_source_ref,
                        signal,
                    )));
            }
        }
        Ok(daemon)
    }

    pub fn states(&self) -> impl Iterator<Item = &AppState> {
        self.states.iter().map(|(_, state)| state)
    }

    pub fn listener_addresses(&self) -> anyhow::Result<Vec<SocketAddr>> {
        self.listeners
            .iter()
            .map(|listener| listener.address().map_err(Into::into))
            .collect()
    }

    #[cfg(feature = "s3-gateway")]
    pub fn s3_listener_address(&self) -> anyhow::Result<Option<SocketAddr>> {
        self.s3
            .as_ref()
            .map(|(listener, _, _)| listener.address().map_err(Into::into))
            .transpose()
    }

    /// A single vault exposes its API at the root; aliases have isolated APIs.
    pub fn router(&self) -> Router {
        let states: Arc<Vec<AppState>> = Arc::new(self.states().cloned().collect());
        let mut router = if self.states.len() == 1 {
            crate::serve::server::create_router_without_status(self.states[0].1.clone())
        } else {
            Router::new()
        };
        // Replace the single-vault status routes with process-wide status.
        router = router
            .route("/health", get(health).with_state(states.clone()))
            .route("/ready", get(ready).with_state(states));
        for (name, state) in &self.states {
            let vault = crate::serve::create_router(state.clone()).fallback(|| async {
                crate::serve::AppError::NotFound("Vault API route not found".into())
            });
            router = router.nest(&format!("/vaults/{name}"), vault);
        }
        router
    }

    /// The caller chooses the shutdown signal; this also makes embedders testable.
    pub async fn run(
        self,
        shutdown: impl std::future::Future<Output = ()> + Send,
    ) -> anyhow::Result<()> {
        let router = self.router();
        let (stop, signal) = tokio::sync::watch::channel(false);
        let mut workers = tokio::task::JoinSet::new();
        for listener in &self.listeners {
            workers.spawn(listener.serve(router.clone(), signal.clone()));
        }
        #[cfg(feature = "s3-gateway")]
        if let Some((listener, _, router)) = &self.s3 {
            workers.spawn(listener.serve(router.clone(), signal.clone()));
        }
        let result = {
            tokio::pin!(shutdown);
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = &mut shutdown => break Ok(()),
                    ended = workers.join_next(), if !workers.is_empty() => {
                        break match ended { Some(Ok(result)) => result,
                            _ => Err(anyhow::anyhow!("TCP listener worker failed")) };
                    },
                    _ = tick.tick() => {
                        #[cfg(feature = "s3-gateway")]
                        if let Some((_,gateway,_)) = &self.s3 { gateway.reap_uploads().await; }
                        for (_, state) in &self.states { maintain(state.clone()).await; }
                    }
                }
            }
        };
        let _ = stop.send(true);
        // Revoke sessions before waiting on clients that may keep connections open.
        let close = self.shutdown().await;
        while let Some(worker) = workers.join_next().await {
            if !matches!(worker, Ok(Ok(()))) {
                tracing::warn!(
                    error_code = "tcp_listener_shutdown_failed",
                    "TCP listener shutdown failed"
                );
            }
        }
        result.and(close)
    }

    pub async fn shutdown(&self) -> anyhow::Result<()> {
        self.auto_stop.send_replace(true);
        for (_, state) in &self.states {
            state.local_api.begin_shutdown();
        }
        for task in std::mem::take(&mut *self.auto_tasks.lock().await) {
            let _ = task.await;
        }
        let mut failure_codes = BTreeSet::new();
        for (_, state) in &self.states {
            if let Err(error) = auth::logout(State(state.clone())).await {
                // Report a finite category, never a provider's credential-bearing
                // error text. Cleanup still continues for every configured owner.
                failure_codes.insert(match &error {
                    crate::serve::AppError::AuditUnavailable(_) => "audit_unavailable",
                    crate::serve::AppError::Internal(message)
                        if message == "Synchronization shutdown failed" =>
                    {
                        "sync_shutdown_failed"
                    }
                    crate::serve::AppError::Internal(message)
                        if message == "Logout worker failed" =>
                    {
                        "logout_worker_failed"
                    }
                    _ => "vault_logout_failed",
                });
            }
            state.local_api.wait_idle().await;
        }
        anyhow::ensure!(
            failure_codes.is_empty(),
            "Vault owner shutdown failed: {}",
            failure_codes.into_iter().collect::<Vec<_>>().join(",")
        );
        Ok(())
    }
}

/// One bounded lookup at a time, with capped exponential retry; no secret cache.
async fn retry_unseal(
    state: AppState,
    environment: Option<String>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut delay_s = 1;
    loop {
        if *stop.borrow() || state.local_api.is_closing() {
            return;
        }
        let result = if let Some(reference) = &environment {
            let password = reference
                .strip_prefix("env:")
                .and_then(|name| std::env::var(name).ok());
            match password {
                Some(password) => auth::login(
                    State(state.clone()),
                    Json(auth::LoginRequest {
                        password: agent_first_data::secret::SecretString::new(password),
                    }),
                )
                .await
                .map(|_| ()),
                None => Err(crate::serve::AppError::Sealed),
            }
        } else {
            crate::serve::auth::sealing::apply_unseal(
                state.clone(),
                crate::serve::auth::sealing::UnsealRequest::Configured,
            )
            .await
            .map(|_| ())
        };
        if result.is_ok() {
            return;
        }
        tracing::warn!(
            error_code = "auto_unseal_unavailable",
            retry_delay_s = delay_s,
            "Auto-unseal is unavailable; vault remains sealed"
        );
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(std::time::Duration::from_secs(delay_s)) => {}
        }
        delay_s = (delay_s * 2).min(30);
    }
}

async fn maintain(state: AppState) {
    let result = crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        slot.as_ref()
            .filter(|vault| vault.try_is_unlocked() == Some(true))
            .map_or(Ok(false), cipherfs::core::Vault::maintain_recovery_claims)
    })
    .await;
    if !matches!(result, Ok(Ok(_))) {
        tracing::warn!(
            error_code = "recovery_notice_maintenance_failed",
            "Recovery notice maintenance failed"
        );
    }
}

async fn snapshot(states: &[AppState]) -> Result<Health, crate::serve::AppError> {
    let mut status = Health {
        status: "ok",
        work_counters: cipherfs::core::work_metrics::snapshot(),
        vaults_count: states.len(),
        ..Default::default()
    };
    #[cfg(feature = "sync")]
    {
        status.directory_delete_attempts_count =
            cipherfs::sync::object_store::directory_delete_attempts_count();
    }
    for state in states {
        let Json(value) = crate::serve::api::recovery::health(State(state.clone())).await?;
        status.sealed_count += usize::from(value["sealed"].as_bool().unwrap_or(true));
        status.audit_unavailable_count += usize::from(value["audit_ready"] != true);
        status.audit_pending_count += usize::from(value["audit_pending"] == true);
        status.staged_bytes = status
            .staged_bytes
            .saturating_add(value["staged_bytes"].as_u64().unwrap_or(0));
        status.recovery_pending_count +=
            value["recovery_pending_count"].as_u64().unwrap_or(0) as usize;
        #[cfg(feature = "sync")]
        {
            status.store_sync_failing_count +=
                crate::serve::api::sync::failing_store_count(state).await;
        }
    }
    if status.sealed_count != 0 {
        status.status = "sealed";
        status.sealed = true;
    }
    if status.sealed_count == 0 && status.audit_unavailable_count != 0 {
        status.status = "audit_unavailable";
    }
    if status.sealed_count == 0
        && status.audit_unavailable_count == 0
        && status.store_sync_failing_count != 0
    {
        status.status = "sync_failing";
    }
    Ok(status)
}
async fn health(
    State(states): State<Arc<Vec<AppState>>>,
) -> Result<Json<Health>, crate::serve::AppError> {
    snapshot(&states).await.map(Json)
}
async fn ready(
    State(states): State<Arc<Vec<AppState>>>,
) -> Result<(StatusCode, Json<Health>), crate::serve::AppError> {
    let health = snapshot(&states).await?;
    Ok((
        if health.sealed_count == 0
            && health.audit_unavailable_count == 0
            && health.store_sync_failing_count == 0
        {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(health),
    ))
}

#[cfg(test)]
#[cfg(feature = "sync")]
mod delete_metrics_tests {
    use super::*;
    use cipherfs::sync::{DirectoryObjectStore, ObjectName, ObjectStore, ObjectStoreLimits};

    #[tokio::test]
    async fn daemon_health_reports_live_directory_delete_attempts() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let store = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())?;
        let before = cipherfs::sync::object_store::directory_delete_attempts_count();
        store.delete(&ObjectName::Segment {
            device: cipherfs::core::DeviceId([7; 32]),
            seq: 1,
            hash: [0; 32],
            len: 0,
        })?;
        let Json(value) = health(State(Arc::new(Vec::new()))).await?;
        assert!(value.directory_delete_attempts_count > before);
        Ok(())
    }
}

#[cfg(test)]
mod work_counter_tests {
    use super::*;

    #[tokio::test]
    async fn health_contains_every_work_counter() -> anyhow::Result<()> {
        let Json(health) = health(State(Arc::new(Vec::new()))).await?;
        let value = serde_json::to_value(health)?;
        let counters = serde_json::to_value(cipherfs::core::work_metrics::snapshot())?;
        assert_eq!(
            value["work_counters"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            counters.as_object().unwrap().keys().collect::<Vec<_>>()
        );
        assert!(value["work_counters"]["metadata_tables_touched_count"].is_u64());
        Ok(())
    }
}
