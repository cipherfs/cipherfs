//! Awaited causal vault synchronization over immutable ciphertext object backends.

use crate::serve::{AppState, error::AppError};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

pub use super::types::{
    AddPeerRequest, PeerInfo, S3SyncConfig, StartSyncRequest, SyncCompletedResponse, SyncStatus,
};

/// Process-local activity; durable apply receipts remain in the core journal.
#[derive(Clone, Default)]
pub struct InternalSyncState {
    #[cfg(feature = "iroh-p2p")]
    pub(in crate::serve) pairing_acceptances: std::sync::Arc<
        tokio::sync::Mutex<std::collections::HashMap<String, super::devices::WebPairing>>,
    >,
    pub syncing: bool,
    pub last_sync: Option<u64>,
    pub last_error: Option<String>,
    /// The session's store/content loops and, when enabled, its only P2P node.
    #[cfg(feature = "sync")]
    pub background: Option<std::sync::Arc<cipherfs::sync::BackgroundSync>>,
    #[cfg(feature = "sync")]
    pub(in crate::serve) peer_vault: Option<std::sync::Arc<cipherfs::core::Vault>>,
    #[cfg(feature = "sync")]
    pub(in crate::serve) credential_session_id: Option<String>,
    /// Whether the session node can use a relay; a relayed peer needs one.
    #[cfg(feature = "iroh-p2p")]
    relayed: bool,
    #[cfg(feature = "iroh-p2p")]
    bind_port: u16,
    #[cfg(feature = "sync")]
    store_open_error: Option<String>,
    /// Polling interval of the session's background loops; `None` keeps the
    /// default. Writes wake the loops whatever this is.
    #[cfg(feature = "sync")]
    pub background_poll_interval: Option<std::time::Duration>,
    #[cfg(feature = "iroh-p2p")]
    peer_binding: std::sync::Arc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for InternalSyncState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("InternalSyncState");
        debug
            .field("syncing", &self.syncing)
            .field("last_sync", &self.last_sync)
            .field("last_error", &self.last_error);
        #[cfg(feature = "sync")]
        debug.field("background_bound", &self.background.is_some());
        debug.finish()
    }
}

impl InternalSyncState {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug)]
pub enum SyncApiError {
    App(AppError),
    Unsupported(&'static str),
    Transport(&'static str),
}

impl From<AppError> for SyncApiError {
    fn from(error: AppError) -> Self {
        Self::App(error)
    }
}

impl IntoResponse for SyncApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::App(error) => return error.into_response(),
            Self::Unsupported(message) => (StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED", message),
            Self::Transport(message) => (StatusCode::BAD_GATEWAY, "SYNC_TRANSPORT_FAILED", message),
        };
        (
            status,
            Json(cipherfs::diagnostics::error(code, &message, false).into_value()),
        )
            .into_response()
    }
}

/// Report observed activity without inventing remote pending counts or peer connectivity.
pub async fn get_sync_status(State(state): State<AppState>) -> Result<Json<SyncStatus>, AppError> {
    let activity = state.sync_state.lock().await.clone();
    #[cfg(feature = "sync")]
    let activity = {
        let mut activity = activity;
        observe_background(&mut activity);
        activity
    };
    // Status remains available while the blocking sync worker owns the vault lock.
    if !activity.syncing {
        if state.vault.lock().await.is_none() {
            return Err(AppError::BadRequest("Vault not opened".into()));
        }
    }
    #[cfg(feature = "iroh-p2p")]
    let peers = peer_infos(&state, &activity, false).await?;
    #[cfg(not(feature = "iroh-p2p"))]
    let peers = Vec::new();
    Ok(Json(SyncStatus {
        available: cfg!(feature = "sync"),
        syncing: activity.syncing,
        last_sync: activity.last_sync.and_then(|timestamp| {
            i64::try_from(timestamp)
                .ok()
                .and_then(crate::timestamp::rfc3339_seconds)
        }),
        pending_operations: None,
        peers,
        last_error: activity.last_error,
    }))
}

/// Separate exchange completion from acknowledged content and audit progress.
/// This snapshot takes no Core lock and remains usable during a slow exchange.
pub async fn get_sync_progress(State(state): State<AppState>) -> Json<serde_json::Value> {
    #[cfg(feature = "sync")]
    {
        let background = state.sync_state.lock().await.background.clone();
        let stores = background
            .map(|background| background.store_status())
            .unwrap_or_default();
        return Json(
            json!({ "cloud_reads": cipherfs::sync::cloud_read_diagnostics(), "stores": stores.iter().enumerate().map(|(index, store)| json!({
            "store_index": index,
            "successful_exchanges_count": store.successful_sync_count,
            "last_exchange_epoch_s": store.last_sync_epoch_s,
            "exchange_in_progress": store.is_syncing,
            "waiting_for_content_segments_count": store.waiting_for_content_segments,
            "content_blocker": store.content_blocker,
            "content_confirmation": store.content_confirmation,
            "index_frontier": store.store_index_frontier.iter().map(|(device, seq)| json!({"device":device,"sequence":seq})).collect::<Vec<_>>(),
            "content_frontier": store.store_content_frontier.iter().map(|(device, seq)| json!({"device":device,"sequence":seq})).collect::<Vec<_>>(),
            "unconfirmed_uploads_count": store.upload_backlog.unconfirmed_count,
            "unconfirmed_uploads_size_bytes": store.upload_backlog.unconfirmed_size_bytes,
            "oldest_unconfirmed_upload_age_ms": store.upload_backlog.oldest_unconfirmed_age_ms,
            "audit": store.audit.as_ref().map(|audit| json!({
                "deferred": audit.deferred, "failed": audit.failed,
                "acknowledged_segments_count": audit.acknowledged_segments_count,
                "acknowledged_length_bytes": audit.acknowledged_length_bytes
            })),
        })).collect::<Vec<_>>() }),
        );
    }
    #[cfg(not(feature = "sync"))]
    {
        let _ = state;
        Json(json!({ "stores": [] }))
    }
}

#[cfg(feature = "sync")]
fn background_error(error: cipherfs::sync::BackgroundSyncError) -> SyncApiError {
    #[cfg(feature = "iroh-p2p")]
    {
        peer_error(error)
    }
    #[cfg(not(feature = "iroh-p2p"))]
    {
        let _ = error;
        SyncApiError::Transport("Background synchronization could not start or stop")
    }
}

#[cfg(feature = "sync")]
fn store_open_failure_summary(
    failures: &[(
        cipherfs::core::storage::StoreConfig,
        cipherfs::sync::ObjectStoreError,
    )],
) -> Option<String> {
    use cipherfs::sync::{BackgroundSyncErrorKind, ObjectStoreError};
    if failures.is_empty() {
        return None;
    }
    if failures
        .iter()
        .any(|(_, error)| matches!(error, ObjectStoreError::AuthorizationRequired { .. }))
    {
        return Some(cipherfs::sync::directory_authorization_message());
    }
    let mut counts = std::collections::BTreeMap::new();
    for (_, error) in failures {
        let category = if matches!(error, ObjectStoreError::Unsupported(_)) {
            "unsupported"
        } else {
            match cipherfs::sync::object_store_error_kind(error) {
                BackgroundSyncErrorKind::Authentication => "authentication",
                BackgroundSyncErrorKind::Unavailable => "unavailable",
                BackgroundSyncErrorKind::Corrupted => "corrupted",
                BackgroundSyncErrorKind::LocalStorage => "local_storage",
                BackgroundSyncErrorKind::Stopped => "stopped",
                _ => "invalid_configuration",
            }
        };
        *counts.entry(category).or_insert(0usize) += 1;
    }
    let context = counts
        .into_iter()
        .map(|(category, count)| format!("{category}: {count}"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "{} configured store(s) could not open ({context})",
        failures.len()
    ))
}

/// Background store targets whose latest exchange failed. Writes keep
/// succeeding locally while a store refuses uploads, so health reports it.
#[cfg(feature = "sync")]
pub(in crate::serve) async fn failing_store_count(state: &AppState) -> usize {
    state
        .sync_state
        .lock()
        .await
        .background
        .as_ref()
        .map_or(0, |background| {
            background
                .store_status()
                .iter()
                .filter(|store| store.last_error.is_some())
                .count()
        })
}

#[cfg(feature = "sync")]
fn observe_background(activity: &mut InternalSyncState) {
    let Some(background) = &activity.background else {
        return;
    };
    let stores = background.store_status();
    let content = background.content_status();
    activity.syncing |= stores.iter().any(|store| store.is_syncing) || content.is_fetching;
    activity.last_sync = activity
        .last_sync
        .into_iter()
        .chain(stores.iter().filter_map(|store| store.last_sync_epoch_s))
        .max();
    let mut errors = activity
        .store_open_error
        .clone()
        .or_else(|| activity.last_error.clone())
        .into_iter()
        .collect::<Vec<_>>();
    let failed = stores
        .iter()
        .filter_map(|store| store.last_error)
        .collect::<Vec<_>>();
    let upgrade = cipherfs::sync::BackgroundSyncErrorKind::UpgradeRequired;
    if failed.contains(&upgrade) {
        errors.push(upgrade.status_message());
    }
    if failed.iter().any(|kind| *kind != upgrade) {
        let mut counts = std::collections::BTreeMap::new();
        for kind in failed.into_iter().filter(|kind| *kind != upgrade) {
            *counts
                .entry(format!("{kind:?}").to_lowercase())
                .or_insert(0usize) += 1;
        }
        errors.push(format!(
            "Background store synchronization failed ({})",
            counts
                .into_iter()
                .map(|(kind, count)| format!("{kind}: {count}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(kind) = content.last_error {
        errors.push(format!(
            "Background content synchronization failed ({})",
            format!("{kind:?}").to_lowercase()
        ));
    }
    if stores.iter().any(|store| {
        store.last_error == Some(cipherfs::sync::BackgroundSyncErrorKind::AuthorizationRequired)
    }) {
        errors.push(cipherfs::sync::directory_authorization_message());
    }
    activity.last_error = (!errors.is_empty()).then(|| errors.join("; "));
}

#[cfg(feature = "sync")]
enum Backend {
    #[cfg(feature = "iroh-p2p")]
    P2p(String),
    Directory(std::path::PathBuf, bool),
    #[cfg(feature = "s3")]
    S3(S3SyncConfig),
    #[cfg(feature = "webdav")]
    WebDav(String),
}

#[cfg(feature = "sync")]
fn select_backend(request: StartSyncRequest) -> Result<Backend, SyncApiError> {
    let sync_type = match request.sync_type.as_str() {
        "" | "auto" if request.store_directory_path.is_some() => "directory",
        "" | "auto" if request.s3_config.is_some() => "s3",
        "" | "auto" if request.webdav_endpoint_url.is_some() => "webdav",
        "" | "auto" if request.peer_address.is_some() => "p2p",
        value => value,
    };
    match sync_type {
        "p2p" => {
            #[cfg(feature = "iroh-p2p")]
            {
                Ok(Backend::P2p(request.peer_address.ok_or_else(|| {
                    AppError::BadRequest(
                        "peer_address must contain a peer NodeAddr JSON document".into(),
                    )
                })?))
            }
            #[cfg(not(feature = "iroh-p2p"))]
            {
                Err(SyncApiError::Unsupported(
                    "P2P vault synchronization is disabled; build with the iroh-p2p feature",
                ))
            }
        }
        "directory" => Ok(Backend::Directory(
            request.store_directory_path.ok_or_else(|| {
                AppError::BadRequest(
                    "store_directory_path is required for directory synchronization".into(),
                )
            })?,
            request.cloud_folder,
        )),
        "webdav" => {
            #[cfg(feature = "webdav")]
            {
                Ok(Backend::WebDav(request.webdav_endpoint_url.ok_or_else(
                    || AppError::BadRequest("webdav_endpoint_url is required".into()),
                )?))
            }
            #[cfg(not(feature = "webdav"))]
            {
                Err(SyncApiError::Unsupported(
                    "WebDAV synchronization needs the webdav feature",
                ))
            }
        }
        "s3" => {
            #[cfg(feature = "s3")]
            {
                Ok(Backend::S3(request.s3_config.ok_or_else(|| {
                    AppError::BadRequest("s3_config is required for S3 synchronization".into())
                })?))
            }
            #[cfg(not(feature = "s3"))]
            {
                Err(SyncApiError::Unsupported(
                    "S3 synchronization is not enabled; build with the s3 feature",
                ))
            }
        }
        _ => Err(AppError::BadRequest(
            "Choose directory, S3 or P2P synchronization with an explicit backend configuration"
                .into(),
        )
        .into()),
    }
}

#[cfg(feature = "sync")]
struct SyncActivity {
    state: std::sync::Arc<tokio::sync::Mutex<InternalSyncState>>,
    finished: bool,
}

#[cfg(feature = "sync")]
impl Drop for SyncActivity {
    fn drop(&mut self) {
        // The guard belongs to an owned job. Cancelling its HTTP waiter cannot
        // strand the activity flag or interrupt an atomic core commit.
        if self.finished {
            return;
        }
        match self.state.try_lock() {
            Ok(mut activity) => {
                activity.syncing = false;
                activity.last_error = Some("Synchronization worker stopped unexpectedly".into());
            }
            _ => match tokio::runtime::Handle::try_current() {
                Ok(runtime) => {
                    let state = self.state.clone();
                    runtime.spawn(async move {
                        let mut activity = state.lock().await;
                        activity.syncing = false;
                        activity.last_error =
                            Some("Synchronization worker stopped unexpectedly".into());
                    });
                }
                _ => {
                    let mut activity = self.state.blocking_lock();
                    activity.syncing = false;
                    activity.last_error =
                        Some("Synchronization worker stopped unexpectedly".into());
                }
            },
        }
    }
}

#[cfg(feature = "sync")]
fn engine_error(error: cipherfs::sync::SyncEngineError) -> SyncApiError {
    use cipherfs::sync::SyncEngineError;
    match error {
        SyncEngineError::Transport(
            error @ cipherfs::sync::ObjectStoreError::AuthorizationRequired { .. },
        ) => AppError::BadRequest(error.to_string()).into(),
        SyncEngineError::Transport(_) => {
            SyncApiError::Transport("Ciphertext object transfer failed; retry synchronization")
        }
        SyncEngineError::ForeignStore => {
            AppError::BadRequest("The store belongs to another vault".into()).into()
        }
        SyncEngineError::Core(
            cipherfs::core::Error::Locked(_) | cipherfs::core::Error::Owned(_),
        ) => AppError::BadRequest("Vault is locked".into()).into(),
        SyncEngineError::Core(cipherfs::core::Error::Corrupted(_)) => AppError::BadRequest(
            "Vault synchronization authentication or integrity validation failed".into(),
        )
        .into(),
        SyncEngineError::Core(_) => {
            AppError::Internal("Vault synchronization failed".into()).into()
        }
    }
}

#[cfg(feature = "iroh-p2p")]
fn peer_error(error: cipherfs::sync::P2pSyncError) -> SyncApiError {
    use cipherfs::sync::P2pSyncError;
    match error {
        P2pSyncError::Engine(error) => engine_error(error),
        P2pSyncError::Core(error) => engine_error(cipherfs::sync::SyncEngineError::Core(error)),
        P2pSyncError::Authentication => {
            AppError::Unauthorized("Peer does not share this vault".into()).into()
        }
        P2pSyncError::Protocol(_) => {
            AppError::BadRequest("Remote P2P synchronization envelope is invalid".into()).into()
        }
        P2pSyncError::Network(_) | P2pSyncError::Store(_) => {
            SyncApiError::Transport("P2P synchronization failed; no completion was acknowledged")
        }
    }
}

/// Relay only when some peer advertises one; local peers need no relay service.
#[cfg(feature = "iroh-p2p")]
fn relay_for<'a>(
    mut peers: impl Iterator<Item = &'a cipherfs::sync::NodeAddr>,
) -> cipherfs::sync::RelayConfig {
    if peers.any(|peer| peer.relay_url().is_some()) {
        cipherfs::sync::RelayConfig::default_relay()
    } else {
        cipherfs::sync::RelayConfig::no_relay()
    }
}

#[cfg(feature = "iroh-p2p")]
fn uses_relay(relay: &cipherfs::sync::RelayConfig) -> bool {
    !matches!(relay.mode, cipherfs::sync::RelayModeEnum::Disabled)
}

#[cfg(feature = "iroh-p2p")]
fn needs_relay_rebind(
    rebind_for_relay: bool,
    requested: Option<&cipherfs::sync::RelayConfig>,
    relayed: bool,
) -> bool {
    rebind_for_relay && requested.is_some_and(uses_relay) && !relayed
}

#[cfg(feature = "iroh-p2p")]
fn parse_peer(address: &str) -> Result<cipherfs::sync::NodeAddr, SyncApiError> {
    cipherfs::sync::node_addr_from_json(address).map_err(|_| {
        AppError::BadRequest("Peer address must be a NodeAddr JSON document".into()).into()
    })
}

/// Saved routes that still parse; the core validated them when they were saved.
#[cfg(feature = "iroh-p2p")]
fn saved_peers(routes: &[String]) -> Vec<(String, cipherfs::sync::NodeAddr)> {
    routes
        .iter()
        .filter_map(|route| {
            Some((
                route.clone(),
                cipherfs::sync::node_addr_from_json(route).ok()?,
            ))
        })
        .collect()
}

#[cfg(feature = "iroh-p2p")]
fn saved_node_id(route: &str) -> Option<cipherfs::sync::NodeId> {
    cipherfs::sync::node_addr_from_json(route)
        .ok()
        .map(|peer| peer.node_id)
}

#[cfg(feature = "iroh-p2p")]
async fn load_saved_peers(
    vault: std::sync::Arc<cipherfs::core::Vault>,
    audited: bool,
) -> Result<Vec<String>, SyncApiError> {
    crate::serve::credentials::spawn_session_worker(move || match audited {
        true => vault.local_sync_peers(),
        false => vault.local_sync_peers_for_status(),
    })
    .await
    .map_err(|_| AppError::Internal("Peer configuration worker failed".into()))?
    .map_err(|error| AppError::from(error).into())
}

/// Bind the session background service under the authentication lifecycle lock.
#[cfg(feature = "iroh-p2p")]
async fn ensure_background(
    state: &AppState,
    relay: Option<cipherfs::sync::RelayConfig>,
    rebind_for_relay: bool,
) -> Result<std::sync::Arc<cipherfs::sync::BackgroundSync>, SyncApiError> {
    let session = state.auth_session.lock().await.clone();
    let worker = state.clone();
    crate::serve::credentials::spawn_session_job(async move {
        ensure_background_for_session(&worker, relay, rebind_for_relay, session).await
    })
    .await
    .map_err(|_| AppError::Internal("Background setup worker failed".into()))?
}

#[cfg(feature = "sync")]
async fn ensure_background_for_session(
    state: &AppState,
    #[cfg(feature = "iroh-p2p")] relay: Option<cipherfs::sync::RelayConfig>,
    #[cfg(feature = "iroh-p2p")] rebind_for_relay: bool,
    session_secret: Option<String>,
) -> Result<std::sync::Arc<cipherfs::sync::BackgroundSync>, SyncApiError> {
    ensure_background_setup(
        state,
        #[cfg(feature = "iroh-p2p")]
        relay,
        #[cfg(feature = "iroh-p2p")]
        rebind_for_relay,
        session_secret,
        async {},
    )
    .await
}

#[cfg(feature = "sync")]
async fn ensure_background_setup(
    state: &AppState,
    #[cfg(feature = "iroh-p2p")] relay: Option<cipherfs::sync::RelayConfig>,
    #[cfg(feature = "iroh-p2p")] rebind_for_relay: bool,
    session_secret: Option<String>,
    admitted: impl std::future::Future<Output = ()> + Send,
) -> Result<std::sync::Arc<cipherfs::sync::BackgroundSync>, SyncApiError> {
    ensure_background_setup_with_port(
        state,
        #[cfg(feature = "iroh-p2p")]
        relay,
        #[cfg(feature = "iroh-p2p")]
        rebind_for_relay,
        session_secret,
        #[cfg(feature = "iroh-p2p")]
        0,
        #[cfg(feature = "iroh-p2p")]
        false,
        admitted,
    )
    .await
}

#[cfg(feature = "sync")]
async fn ensure_background_setup_with_port(
    state: &AppState,
    #[cfg(feature = "iroh-p2p")] relay: Option<cipherfs::sync::RelayConfig>,
    #[cfg(feature = "iroh-p2p")] rebind_for_relay: bool,
    session_secret: Option<String>,
    #[cfg(feature = "iroh-p2p")] bind_port: u16,
    #[cfg(feature = "iroh-p2p")] require_exact_relay: bool,
    admitted: impl std::future::Future<Output = ()> + Send,
) -> Result<std::sync::Arc<cipherfs::sync::BackgroundSync>, SyncApiError> {
    // Logout and replacement login cannot finish while setup owns extra Vault
    // handles. A queued resume belongs to the session that queued it.
    let _lifecycle = crate::serve::credentials::session_lifecycle(state).await?;
    if *state.auth_session.lock().await != session_secret {
        return Err(AppError::Unauthorized(
            "Vault session changed during synchronization setup".into(),
        )
        .into());
    }
    let session_id = session_secret
        .as_deref()
        .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
    let credentials = crate::serve::credentials::credentials_for_session(state, session_id)?;
    #[cfg(feature = "iroh-p2p")]
    let binding = state.sync_state.lock().await.peer_binding.clone();
    #[cfg(feature = "iroh-p2p")]
    let _binding = binding.lock().await;
    let vault = {
        let slot = state.vault.lock().await;
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::BadRequest("Vault not opened".into()))?;
        if !vault.info().unlocked {
            return Err(AppError::BadRequest("Vault is locked".into()).into());
        }
        std::sync::Arc::new(vault.clone())
    };
    admitted.await;
    if *state.auth_session.lock().await != session_secret {
        return Err(AppError::Unauthorized(
            "Vault session changed during synchronization setup".into(),
        )
        .into());
    }
    let stale = {
        let mut activity = state.sync_state.lock().await;
        if activity
            .peer_vault
            .as_ref()
            .is_some_and(|owner| owner.shares_state_with(&vault))
            && activity.credential_session_id.as_deref() == Some(session_id)
        {
            #[cfg(feature = "iroh-p2p")]
            let needs_relay =
                needs_relay_rebind(rebind_for_relay, relay.as_ref(), activity.relayed)
                    || (require_exact_relay
                        && relay
                            .as_ref()
                            .is_some_and(|relay| uses_relay(relay) != activity.relayed))
                    || (bind_port != 0 && activity.bind_port != bind_port);
            #[cfg(not(feature = "iroh-p2p"))]
            let needs_relay = false;
            if let Some(background) = activity.background.as_ref().filter(|_| !needs_relay) {
                return Ok(background.clone());
            }
        }
        // A different vault, or a relayed peer for a direct-only node: rebind.
        activity.peer_vault = None;
        activity.background.take()
    };
    if let Some(stale) = stale {
        stale.shutdown().await.map_err(background_error)?;
    }
    #[cfg(feature = "iroh-p2p")]
    let peers = saved_peers(&load_saved_peers(vault.clone(), true).await?)
        .into_iter()
        .map(|(_, peer)| peer)
        .collect::<Vec<_>>();
    let (stores, failures) = {
        let vault = vault.clone();
        let context = credentials.context.clone();
        crate::serve::credentials::spawn_session_worker(move || {
            cipherfs::sync::configured_stores_with_credential_context(&vault, context)
        })
        .await
        .map_err(|_| AppError::Internal("Store configuration worker failed".into()))?
        .map_err(AppError::from)?
    };
    let store_open_error = store_open_failure_summary(&failures);
    // Web reports unusable configuration while still starting healthy stores.
    // Credential rejection remains a hard setup failure in the shared helper.
    let failures = failures
        .into_iter()
        .filter(|(_, error)| {
            !matches!(
                error,
                cipherfs::sync::ObjectStoreError::InvalidConfiguration(_)
                    | cipherfs::sync::ObjectStoreError::Unsupported(_)
            )
        })
        .collect();
    let stores = {
        let vault = vault.clone();
        let context = credentials.context.clone();
        crate::serve::credentials::spawn_session_worker(move || {
            cipherfs::sync::configured_background_stores_from_opened(
                &vault, context, stores, failures,
            )
        })
        .await
        .map_err(|_| AppError::Internal("Store configuration worker failed".into()))?
        .map_err(engine_error)?
    };
    for target in &stores {
        credentials.track(&target.store)?;
    }
    let poll_interval = state.sync_state.lock().await.background_poll_interval;
    let mut options = cipherfs::sync::BackgroundSyncOptions {
        #[cfg(feature = "iroh-p2p")]
        bind_port,
        #[cfg(feature = "iroh-p2p")]
        relay: relay.unwrap_or_else(|| relay_for(peers.iter())),
        #[cfg(feature = "iroh-p2p")]
        peers,
        stores,
        ..Default::default()
    }
    .with_daemon_audit(state.local_api.audit_daemon);
    if let Some(poll_interval) = poll_interval {
        options.poll_interval = poll_interval;
    }
    #[cfg(feature = "iroh-p2p")]
    let relayed = uses_relay(&options.relay);
    let background = std::sync::Arc::new(
        cipherfs::sync::BackgroundSync::start(
            vault.clone(),
            options,
            credentials.artifact_options.logical_limits(),
        )
        .await
        .map_err(background_error)?,
    );
    if let Err(error) = credentials.track_background(&background) {
        let _ = background.shutdown().await;
        return Err(error.into());
    }
    let installed = {
        let slot = state.vault.lock().await;
        let valid = slot
            .as_ref()
            .is_some_and(|current| current.shares_state_with(&vault))
            && vault.info().unlocked
            && *state.auth_session.lock().await == session_secret;
        if valid {
            let mut activity = state.sync_state.lock().await;
            activity.credential_session_id = Some(credentials.session_id.clone());
            activity.background = Some(background.clone());
            activity.peer_vault = Some(vault);
            #[cfg(feature = "iroh-p2p")]
            {
                activity.relayed = relayed;
                activity.bind_port = bind_port;
            }
            activity.last_error = store_open_error.clone();
            activity.store_open_error = store_open_error;
        }
        valid
    };
    if !installed {
        let _ = background.shutdown().await;
        return Err(AppError::Unauthorized(
            "Vault session changed during synchronization setup".into(),
        )
        .into());
    }
    Ok(background)
}

/// Read an operational snapshot or change saved routes under the vault slot lock, so no extra handle
/// keeps the database open after logout. `None` means no vault is open.
#[cfg(feature = "iroh-p2p")]
async fn with_saved_peers<T: Send + 'static>(
    state: &AppState,
    change: impl FnOnce(&mut Vec<String>) -> T + Send + 'static,
    save: bool,
) -> Result<Option<T>, SyncApiError> {
    let worker = state.clone();
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = worker.vault.blocking_lock();
        let Some(vault) = slot.as_ref() else {
            return Ok(None);
        };
        let mut routes = if save {
            vault.local_sync_peers()
        } else {
            vault.local_sync_peers_operational_snapshot()
        }
        .map_err(AppError::from)?;
        let value = change(&mut routes);
        if save {
            vault
                .set_local_sync_peers(&routes)
                .map_err(|error| match error {
                    cipherfs::core::Error::InvalidConfig(_) => {
                        AppError::BadRequest("Too many saved peers".into())
                    }
                    error => AppError::from(error),
                })?;
        }
        Ok(Some(value))
    })
    .await
    .map_err(|_| AppError::Internal("Peer configuration worker failed".into()))?
}

/// Read saved routes under the vault slot lock; `None` means no vault is open.
#[cfg(feature = "iroh-p2p")]
async fn read_saved_peers(
    state: &AppState,
    audited: bool,
) -> Result<Option<Vec<String>>, SyncApiError> {
    if audited {
        return with_saved_peers(state, std::mem::take, false).await;
    }
    let worker = state.clone();
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = worker.vault.blocking_lock();
        let Some(vault) = slot.as_ref() else {
            return Ok(None);
        };
        Ok(Some(
            vault
                .local_sync_peers_for_status()
                .map_err(AppError::from)?,
        ))
    })
    .await
    .map_err(|_| AppError::Internal("Peer configuration worker failed".into()))?
}

/// Resume configured stores or peers for the currently authenticated session.
#[cfg(feature = "sync")]
pub async fn resume_background(state: AppState) {
    let session = state.auth_session.lock().await.clone();
    resume_background_for_session(state, session).await;
}

/// The authentication handler captures this credential before queuing resume.
#[cfg(feature = "sync")]
pub(in crate::serve) async fn resume_background_for_session(
    state: AppState,
    session: Option<String>,
) {
    let worker = state.clone();
    let configured = crate::serve::credentials::spawn_session_worker(move || {
        let slot = worker.vault.blocking_lock();
        let Some(vault) = slot.as_ref() else {
            return Ok(false);
        };
        let stores = vault.stores()?;
        #[cfg(feature = "iroh-p2p")]
        let has_peers = !vault.local_sync_peers()?.is_empty();
        #[cfg(not(feature = "iroh-p2p"))]
        let has_peers = false;
        Ok::<_, cipherfs::core::Error>(!stores.is_empty() || has_peers)
    })
    .await;
    if *state.auth_session.lock().await != session {
        return;
    }
    match configured {
        Ok(Ok(false)) => return,
        Ok(Ok(true)) => {}
        _ => {
            record_background_error(
                &state,
                &session,
                "Saved synchronization configuration could not be read",
            )
            .await;
            return;
        }
    }
    if ensure_background_for_session(
        &state,
        #[cfg(feature = "iroh-p2p")]
        None,
        #[cfg(feature = "iroh-p2p")]
        false,
        session.clone(),
    )
    .await
    .is_err()
        && *state.auth_session.lock().await == session
    {
        record_background_error(
            &state,
            &session,
            "Background synchronization could not start",
        )
        .await;
    }
}

#[cfg(feature = "sync")]
async fn record_background_error(state: &AppState, session: &Option<String>, message: &str) {
    let current = state.auth_session.lock().await;
    if *current == *session {
        state.sync_state.lock().await.last_error = Some(message.into());
    }
}

/// Wake background peers and stores after a successful mutating request.
#[cfg(feature = "sync")]
pub async fn notify_after_mutation(
    axum::extract::State(state): axum::extract::State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    use axum::http::Method;
    let mutates = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    let response = next.run(request).await;
    if mutates && response.status().is_success() {
        if let Some(background) = &state.sync_state.lock().await.background {
            background.notify_change();
        }
    }
    response
}

#[cfg(feature = "iroh-p2p")]
fn background_peer_info(
    address: String,
    status: Option<&cipherfs::sync::BackgroundPeerStatus>,
    id: String,
) -> PeerInfo {
    let Some(status) = status else {
        return PeerInfo {
            id,
            address,
            status: "stopped".into(),
            successful_syncs: 0,
            last_error: None,
        };
    };
    let state = if status.is_syncing {
        "syncing"
    } else if status.last_error.is_some() {
        "failed"
    } else if status.successful_sync_count > 0 {
        "synced"
    } else {
        "waiting"
    };
    PeerInfo {
        id,
        address,
        status: state.into(),
        successful_syncs: status.successful_sync_count,
        last_error: status
            .last_error
            .map(|kind| format!("{kind:?}").to_lowercase()),
    }
}

/// Saved peers with the status of their running loop, if any. Status polling
/// passes `audited: false`; it is exempt from access audit.
#[cfg(feature = "iroh-p2p")]
async fn peer_infos(
    state: &AppState,
    activity: &InternalSyncState,
    audited: bool,
) -> Result<Vec<PeerInfo>, AppError> {
    let saved =
        match &activity.peer_vault {
            Some(vault) => load_saved_peers(vault.clone(), audited)
                .await
                .map_err(|error| match error {
                    SyncApiError::App(error) => error,
                    _ => AppError::Internal("Saved P2P peers could not be read".into()),
                })?,
            // A blocking object-store sync owns the vault slot; report no peers.
            None if activity.syncing => return Ok(Vec::new()),
            None => match read_saved_peers(state, audited).await {
                Ok(saved) => saved.unwrap_or_default(),
                Err(SyncApiError::App(error)) => return Err(error),
                Err(_) => {
                    return Err(AppError::Internal(
                        "Saved P2P peers could not be read".into(),
                    ));
                }
            },
        };
    let statuses = match &activity.background {
        Some(background) => background.status().await,
        None => Vec::new(),
    };
    Ok(saved_peers(&saved)
        .into_iter()
        .map(|(route, peer)| {
            let status = statuses
                .iter()
                .find(|status| status.node_id == peer.node_id);
            background_peer_info(
                route,
                status,
                cipherfs::sync::node_id_to_text(&peer.node_id),
            )
        })
        .collect())
}

#[cfg(feature = "iroh-p2p")]
async fn perform_peer_sync(
    state: &AppState,
    address: &str,
) -> Result<cipherfs::sync::SyncReport, SyncApiError> {
    // The address is the NodeAddr JSON document returned by a peer.
    let peer = parse_peer(address)?;
    let node = ensure_background(state, Some(relay_for(std::iter::once(&peer))), true).await?;
    let owner = state
        .sync_state
        .lock()
        .await
        .peer_vault
        .clone()
        .ok_or_else(|| AppError::Unauthorized("Vault session changed".into()))?;
    let session_secret = state.auth_session.lock().await.clone();
    let report = node.synchronize(peer).await.map_err(peer_error)?;
    let slot = state.vault.lock().await;
    if !slot
        .as_ref()
        .is_some_and(|current| current.shares_state_with(&owner))
        || !owner.info().unlocked
        || *state.auth_session.lock().await != session_secret
    {
        return Err(
            AppError::Unauthorized("Vault session changed during synchronization".into()).into(),
        );
    }
    Ok(report)
}

#[cfg(feature = "sync")]
fn perform_sync(
    state: &AppState,
    backend: Backend,
    credentials: std::sync::Arc<crate::serve::credentials::SessionCredentials>,
) -> Result<cipherfs::sync::SyncReport, SyncApiError> {
    use cipherfs::sync::{ObjectStore, VaultSyncEngine};
    let vault = {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::BadRequest("Vault not opened".into()))?;
        if !vault.info().unlocked {
            return Err(AppError::BadRequest("Vault is locked".into()).into());
        }
        vault.clone()
    };
    if credentials.context.is_closed() {
        return Err(AppError::Unauthorized("Credential session expired or revoked".into()).into());
    }
    // The exchange configures its store first, with the location and
    // credential reference it opened the store with.
    let (store, config): (
        std::sync::Arc<dyn ObjectStore>,
        cipherfs::core::storage::StoreConfig,
    ) = match backend {
        #[cfg(feature = "iroh-p2p")]
        Backend::P2p(_) => {
            return Err(AppError::Internal(
                "P2P synchronization requires its async transport".into(),
            )
            .into());
        }
        Backend::Directory(path, cloud_folder) => {
            let location = cipherfs::core::storage::StoreLocation::Directory { cloud_folder, path };
            let store = cipherfs::sync::open_store_for_vault_with_credential_context(
                &vault,
                &location,
                None,
                credentials.context.clone(),
            )
            .map_err(|error| AppError::BadRequest(error.to_string()))?;
            let id = VaultSyncEngine::new(&vault, store.as_ref())
                .store_id()
                .map_err(engine_error)?;
            (
                store,
                cipherfs::core::storage::StoreConfig::new(id, location),
            )
        }
        #[cfg(feature = "webdav")]
        Backend::WebDav(endpoint_url) => {
            let location = cipherfs::sync::WebDavLocation::new(endpoint_url)
                .map_err(|_| AppError::BadRequest("Invalid WebDAV public collection URL".into()))?
                .store_location();
            let store = cipherfs::sync::open_store_for_vault_with_credential_context(
                &vault,
                &location,
                cipherfs::sync::store_id_for_location(&vault, &location).map_err(AppError::from)?,
                credentials.context.clone(),
            )
            .map_err(|_| {
                AppError::BadRequest("Invalid WebDAV synchronization configuration".into())
            })?;
            let id = VaultSyncEngine::new(&vault, store.as_ref())
                .store_id()
                .map_err(engine_error)?;
            (
                store,
                cipherfs::core::storage::StoreConfig::new(id, location),
            )
        }
        #[cfg(feature = "s3")]
        Backend::S3(config) => {
            if let Some(endpoint) = &config.endpoint {
                if config.use_tls && !endpoint.starts_with("https://") {
                    return Err(AppError::BadRequest("S3 endpoint requires TLS".into()).into());
                }
            } else if !config.use_tls {
                return Err(
                    AppError::BadRequest("An explicit HTTP endpoint is required".into()).into(),
                );
            }
            let location = cipherfs::core::storage::StoreLocation::S3 {
                bucket: config.bucket,
                region: config.region,
                endpoint: config.endpoint,
                prefix: config.prefix,
            };
            let id =
                cipherfs::sync::store_id_for_location(&vault, &location).map_err(AppError::from)?;
            let explicit_reference = config.credential_ref.is_some();
            let credential_ref = config.credential_ref.map(|reference| {
                cipherfs::core::storage::CredentialReference {
                    source: reference.source,
                    name: reference.name,
                }
            });
            let context = match credential_ref.clone() {
                Some(reference) => credentials
                    .context
                    .with_credential_reference(
                        cipherfs::sync::CredentialRequest::new(id, location.clone()).map_err(
                            |_| AppError::BadRequest("Invalid S3 credential reference".into()),
                        )?,
                        reference,
                    )
                    .map_err(|_| AppError::BadRequest("Invalid S3 credential reference".into()))?,
                None => credentials.context.clone(),
            };
            let opened = if explicit_reference {
                cipherfs::sync::stores::open_store_with_credential_context(&location, id, context)
            } else {
                cipherfs::sync::open_store_for_vault_with_credential_context(
                    &vault, &location, id, context,
                )
            };
            let store = opened.map_err(|_| {
                AppError::BadRequest("Invalid S3 synchronization configuration".into())
            })?;
            let id = VaultSyncEngine::new(&vault, store.as_ref())
                .store_id()
                .map_err(engine_error)?;
            let mut config = cipherfs::core::storage::StoreConfig::new(id, location);
            config.credential_ref = credential_ref;
            (store, config)
        }
    };
    credentials.track(&store)?;
    // Reads can fetch content the store holds from now on.
    cipherfs::sync::configure_exchange_store(&vault, config)
        .map_err(|error| engine_error(error.into()))?;
    cipherfs::sync::register_store_content_source(&vault, store.clone())
        .map_err(|error| engine_error(error.into()))?;
    VaultSyncEngine::new(&vault, store.as_ref())
        .with_logical_artifact_limits(credentials.artifact_options.logical_limits())
        .with_publication_barrier(true)
        .synchronize()
        .map_err(engine_error)
}

/// Add a persistent Directory location using the same validation/identity path
/// as the local CLI. All filesystem work belongs to the admitted session worker.
#[cfg(feature = "sync")]
pub async fn add_directory_store(
    State(state): State<AppState>,
    Json(request): Json<cipherfs::protocol::DirectoryStoreRequest>,
) -> Result<Json<cipherfs::protocol::StoreFormat>, AppError> {
    let credentials = crate::serve::credentials::request_credentials()?;
    crate::serve::credentials::spawn_session_worker(move || {
        if credentials.context.is_closed() {
            return Err(AppError::Unauthorized("Session expired or revoked".into()));
        }
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?
            .clone();
        drop(slot);
        let reply = super::local_commands::add_store(
            &vault,
            cipherfs::core::storage::StoreLocation::Directory {
                path: request.path,
                cloud_folder: request.cloud_folder,
            },
            None,
            cipherfs::core::ObjectNameEncoding::CURRENT,
            None,
            None,
            &credentials,
        )?;
        let super::local_commands::LocalReply::StoreAdd { id, .. } = reply else {
            return Err(AppError::Internal(
                "Invalid store configuration result".into(),
            ));
        };
        let store = vault
            .stores()?
            .into_iter()
            .find(|store| store.id == id)
            .ok_or_else(|| AppError::Internal("Configured store is unavailable".into()))?;
        Ok(Json(cipherfs::protocol::StoreFormat {
            id: id.to_string(),
            location: cipherfs::sync::store_label(&store.location),
            name_encoding: store.name_encoding.text_id().into(),
            cloud_folder: store.location.is_cloud_folder(),
        }))
    })
    .await
    .map_err(|_| AppError::Internal("Store configuration worker failed".into()))?
}
#[cfg(not(feature = "sync"))]
pub async fn add_directory_store(
    State(_state): State<AppState>,
    Json(_request): Json<cipherfs::protocol::DirectoryStoreRequest>,
) -> Result<Json<cipherfs::protocol::StoreFormat>, AppError> {
    Err(AppError::Unsupported(
        "Synchronization is unavailable in this build".into(),
    ))
}

/// Wait for authenticated file/journal commits before acknowledging synchronization.
#[cfg(feature = "sync")]
pub async fn start_sync(
    State(state): State<AppState>,
    Json(request): Json<StartSyncRequest>,
) -> Result<Json<SyncCompletedResponse>, SyncApiError> {
    let credentials = crate::serve::credentials::request_credentials()?;
    let backend = select_backend(request)?;
    let sync_type = match &backend {
        #[cfg(feature = "iroh-p2p")]
        Backend::P2p(_) => "p2p",
        Backend::Directory(..) => "directory",
        #[cfg(feature = "s3")]
        Backend::S3(_) => "s3",
        #[cfg(feature = "webdav")]
        Backend::WebDav(_) => "webdav",
    }
    .to_owned();
    {
        let mut activity = state.sync_state.lock().await;
        if activity.syncing {
            return Err(AppError::Conflict("Synchronization is already running".into()).into());
        }
        activity.syncing = true;
        activity.last_error = None;
    }
    let report = crate::serve::credentials::spawn_session_job(async move {
        let mut activity_guard = SyncActivity {
            state: state.sync_state.clone(),
            finished: false,
        };
        let result = match backend {
            #[cfg(feature = "iroh-p2p")]
            Backend::P2p(address) => perform_peer_sync(&state, &address).await,
            backend => {
                let worker_state = state.clone();
                crate::serve::credentials::spawn_session_worker(move || {
                    perform_sync(&worker_state, backend, credentials)
                })
                .await
                .map_err(|_| AppError::Internal("Synchronization worker failed".into()))
                .map_err(SyncApiError::from)
                .and_then(|result| result)
            }
        };
        {
            let mut activity = state.sync_state.lock().await;
            // The owned job outlives a cancelled HTTP waiter. Disarm cleanup
            // before another request can own the activity flag.
            activity_guard.finished = true;
            activity.syncing = false;
            if result.is_ok() {
                activity.last_sync = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|time| time.as_secs());
            } else {
                activity.last_error =
                    Some("Synchronization failed; no completion was acknowledged".into());
            }
        }
        result
    })
    .await
    .map_err(|_| AppError::Internal("Synchronization worker failed".into()))??;
    Ok(Json(SyncCompletedResponse {
        status: "sync_completed".into(),
        sync_type,
        uploaded_segments: report.uploaded_segments,
        uploaded_size_bytes: report.uploaded_size_bytes,
        applied_segments: report.applied_segments,
        pending_segments: report.pending_segments,
        recovery_proof_deferred: report.recovery_proof_deferred,
    }))
}

#[cfg(not(feature = "sync"))]
pub async fn start_sync(
    State(_state): State<AppState>,
    Json(_request): Json<StartSyncRequest>,
) -> Result<Json<SyncCompletedResponse>, SyncApiError> {
    Err(SyncApiError::Unsupported(
        "Vault synchronization is not enabled; build with the sync feature",
    ))
}

#[cfg(not(feature = "iroh-p2p"))]
pub async fn get_node_address(
    State(_state): State<AppState>,
) -> Result<Json<serde_json::Value>, SyncApiError> {
    Err(SyncApiError::Unsupported(
        "P2P vault synchronization is disabled",
    ))
}

#[cfg(feature = "iroh-p2p")]
pub async fn get_node_address(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, SyncApiError> {
    let node = ensure_background(
        &state,
        Some(cipherfs::sync::RelayConfig::default_relay()),
        false,
    )
    .await?;
    let address = node.node_addr().await.map_err(peer_error)?;
    let address = cipherfs::sync::node_addr_to_json(&address)
        .map_err(|_| AppError::Internal("Node address could not be encoded".into()))?;
    let address: serde_json::Value = serde_json::from_str(&address)
        .map_err(|_| AppError::Internal("Node address could not be encoded".into()))?;
    Ok(Json(
        json!({ "node_id": cipherfs::sync::node_id_to_text(&node.node_id()), "node_address": address }),
    ))
}

#[cfg(feature = "iroh-p2p")]
fn local_peer_error(error: SyncApiError) -> AppError {
    match error {
        SyncApiError::App(error) => error,
        SyncApiError::Unsupported(message) => AppError::Unsupported(message.into()),
        SyncApiError::Transport(message) => AppError::Internal(message.into()),
    }
}

/// Configure the owner's existing background node for a local CLI request.
#[cfg(feature = "iroh-p2p")]
async fn local_peer_node(
    state: &AppState,
    direct: bool,
    port: u16,
) -> Result<std::sync::Arc<cipherfs::sync::BackgroundSync>, AppError> {
    let session = state.auth_session.lock().await.clone();
    let relay = if direct {
        cipherfs::sync::RelayConfig::no_relay()
    } else {
        cipherfs::sync::RelayConfig::default_relay()
    };
    ensure_background_setup_with_port(state, Some(relay), true, session, port, true, async {})
        .await
        .map_err(local_peer_error)
}

#[cfg(feature = "iroh-p2p")]
pub(in crate::serve) async fn local_sync_peer(
    state: AppState,
    request: super::local_commands::LocalPeerRequest,
) -> Result<serde_json::Value, AppError> {
    let timeout = std::time::Duration::from_secs(request.timeout_s);
    if request.timeout_s == 0 || std::time::Instant::now().checked_add(timeout).is_none() {
        return Err(AppError::BadRequest(
            "P2P timeout must be a representable positive duration".into(),
        ));
    }
    if request.server == request.peer.is_some() {
        return Err(AppError::BadRequest(
            "Client mode requires a peer; server mode forbids one".into(),
        ));
    }
    // The owned operation outlives a cancelled HTTP waiter, like ordinary sync.
    crate::serve::credentials::spawn_session_job(async move {
        let node = local_peer_node(&state, request.direct, request.port).await?;
        if request.server {
            let address = tokio::time::timeout(timeout, node.node_addr())
                .await
                .map_err(|_| AppError::Internal("P2P operation timed out".into()))?
                .map_err(peer_error)
                .map_err(local_peer_error)?;
            let address = cipherfs::sync::node_addr_to_json(&address)
                .map_err(|_| AppError::Internal("Node address could not be encoded".into()))?;
            let address: serde_json::Value = serde_json::from_str(&address)
                .map_err(|_| AppError::Internal("Node address could not be encoded".into()))?;
            return Ok(json!({"node_addr":address}));
        }
        let peer = parse_peer(
            request
                .peer
                .as_deref()
                .ok_or_else(|| AppError::BadRequest("Missing peer".into()))?,
        )
        .map_err(local_peer_error)?;
        let session = state.auth_session.lock().await.clone();
        let owner = state
            .sync_state
            .lock()
            .await
            .peer_vault
            .clone()
            .ok_or_else(|| AppError::Unauthorized("Vault session changed".into()))?;
        let exchange = async {
            let report = node
                .synchronize(peer)
                .await
                .map_err(peer_error)
                .map_err(local_peer_error)?;
            let worker = owner.clone();
            let content = crate::serve::credentials::spawn_session_worker(move || {
                worker.fetch_missing_content()
            })
            .await
            .map_err(|_| AppError::Internal("Content worker failed".into()))??;
            Ok::<_, AppError>((report, content))
        };
        let (report, content) = tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| {
                AppError::Internal(
                    "P2P operation timed out; inspect committed state before retrying".into(),
                )
            })??;
        let slot = state.vault.lock().await;
        if !slot
            .as_ref()
            .is_some_and(|vault| vault.shares_state_with(&owner))
            || !owner.info().unlocked
            || *state.auth_session.lock().await != session
        {
            return Err(AppError::Unauthorized(
                "Vault session changed during synchronization".into(),
            ));
        }
        Ok(json!({
            "uploaded_segments_count":report.uploaded_segments,
            "uploaded_size_bytes":report.uploaded_size_bytes,
            "applied_segments_count":report.applied_segments,
            "pending_segments_count":report.pending_segments,
            "fetched_units_count":content.fetched_units,
            "missing_units_count":content.missing_units,
        }))
    })
    .await
    .map_err(|_| AppError::Internal("Local peer worker failed".into()))?
}

#[cfg(not(feature = "iroh-p2p"))]
pub(in crate::serve) async fn local_sync_peer(
    _state: AppState,
    _request: super::local_commands::LocalPeerRequest,
) -> Result<serde_json::Value, AppError> {
    Err(AppError::Unsupported(
        "P2P synchronization requires the iroh-p2p feature".into(),
    ))
}

#[cfg(feature = "iroh-p2p")]
pub(in crate::serve) async fn local_register_read_peer(
    state: AppState,
    peer: String,
    direct: bool,
) -> Result<(), AppError> {
    let address = parse_peer(&peer).map_err(local_peer_error)?;
    let node = if direct {
        local_peer_node(&state, true, 0).await?
    } else {
        ensure_background(&state, Some(relay_for(std::iter::once(&address))), true)
            .await
            .map_err(local_peer_error)?
    };
    node.connect_content_peer(address)
        .await
        .map_err(peer_error)
        .map_err(local_peer_error)
}

#[cfg(not(feature = "iroh-p2p"))]
pub(in crate::serve) async fn local_register_read_peer(
    _state: AppState,
    _peer: String,
    _direct: bool,
) -> Result<(), AppError> {
    Err(AppError::Unsupported(
        "P2P read sources require the iroh-p2p feature".into(),
    ))
}

#[cfg(not(feature = "iroh-p2p"))]
pub async fn add_peer(
    State(_state): State<AppState>,
    Json(_request): Json<AddPeerRequest>,
) -> Result<Json<PeerInfo>, SyncApiError> {
    Err(SyncApiError::Unsupported(
        "P2P vault synchronization is disabled",
    ))
}

#[cfg(not(feature = "iroh-p2p"))]
pub async fn get_peer(
    State(_state): State<AppState>,
    axum::extract::Path(_peer_id): axum::extract::Path<String>,
) -> Result<Json<PeerInfo>, SyncApiError> {
    Err(SyncApiError::Unsupported(
        "P2P vault synchronization is disabled",
    ))
}

#[cfg(not(feature = "iroh-p2p"))]
pub async fn remove_peer(
    State(_state): State<AppState>,
    axum::extract::Path(_peer_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, SyncApiError> {
    Err(SyncApiError::Unsupported(
        "P2P vault synchronization is disabled",
    ))
}

/// Save a peer route on this client and synchronize with it in the background.
/// A route for an already saved peer identity replaces the old route.
#[cfg(feature = "iroh-p2p")]
pub async fn add_peer(
    State(state): State<AppState>,
    Json(request): Json<AddPeerRequest>,
) -> Result<Json<PeerInfo>, SyncApiError> {
    let peer = parse_peer(&request.address)?;
    // Store the canonical serialization so saved routes compare and parse reliably.
    let route = cipherfs::sync::node_addr_to_json(&peer)
        .map_err(|_| AppError::BadRequest("Peer address could not be saved".into()))?;
    let background =
        ensure_background(&state, Some(relay_for(std::iter::once(&peer))), true).await?;
    background
        .add_peer(peer.clone())
        .await
        .map_err(|error| match error {
            cipherfs::sync::P2pSyncError::Protocol(_) => {
                AppError::BadRequest("A peer cannot be this node".into()).into()
            }
            error => peer_error(error),
        })?;
    let node_id = peer.node_id;
    let saved_route = route.clone();
    if let Err(error) = update_saved_peers(&state, move |routes| {
        routes.retain(|saved| saved_node_id(saved) != Some(node_id));
        routes.push(saved_route);
    })
    .await
    {
        background.remove_peer(peer.node_id);
        return Err(error);
    }
    let status = background
        .status()
        .await
        .into_iter()
        .find(|status| status.node_id == peer.node_id);
    Ok(Json(background_peer_info(
        route,
        status.as_ref(),
        cipherfs::sync::node_id_to_text(&peer.node_id),
    )))
}

/// Report one saved peer.
#[cfg(feature = "iroh-p2p")]
pub async fn get_peer(
    State(state): State<AppState>,
    axum::extract::Path(peer_id): axum::extract::Path<String>,
) -> Result<Json<PeerInfo>, SyncApiError> {
    let activity = state.sync_state.lock().await.clone();
    peer_infos(&state, &activity, true)
        .await?
        .into_iter()
        .find(|peer| peer.id == peer_id)
        .map(Json)
        .ok_or_else(|| AppError::NotFound("Peer is not configured".into()).into())
}

/// Forget a saved peer and stop its loop. The node still serves its requests.
#[cfg(feature = "iroh-p2p")]
pub async fn remove_peer(
    State(state): State<AppState>,
    axum::extract::Path(peer_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, SyncApiError> {
    let node_id = cipherfs::sync::node_id_from_text(&peer_id)
        .map_err(|_| AppError::BadRequest("Invalid peer identity".into()))?;
    let mut removed = update_saved_peers(&state, move |routes| {
        let before = routes.len();
        routes.retain(|saved| saved_node_id(saved) != Some(node_id));
        routes.len() != before
    })
    .await?;
    if let Some(background) = &state.sync_state.lock().await.background {
        removed |= background.remove_peer(node_id);
    }
    if !removed {
        return Err(AppError::NotFound("Peer is not configured".into()).into());
    }
    Ok(Json(json!({ "status": "removed", "id": peer_id })))
}

/// Read-modify-write the encrypted saved routes, serialized with node binding.
#[cfg(feature = "iroh-p2p")]
async fn update_saved_peers<T: Send + 'static>(
    state: &AppState,
    change: impl FnOnce(&mut Vec<String>) -> T + Send + 'static,
) -> Result<T, SyncApiError> {
    let binding = state.sync_state.lock().await.peer_binding.clone();
    let _binding = binding.lock().await;
    with_saved_peers(state, change, true)
        .await?
        .ok_or_else(|| AppError::BadRequest("Vault not opened".into()).into())
}

#[cfg(test)]
#[cfg(feature = "iroh-p2p")]
mod tests {
    use super::*;
    use cipherfs::sync::RelayConfig;

    #[tokio::test]
    async fn peer_status_snapshots_are_unaudited_with_both_owner_paths() {
        use cipherfs::core::audit::{AuditContext, AuditOperation};
        let root = tempfile::tempdir().expect("create fixture");
        let path = root.path().join("vault");
        let vault = cipherfs::core::Vault::create(&path, "pw").expect("create vault");
        let state = AppState::new(path);
        *state.vault.lock().await = Some(vault.clone());
        let context = AuditContext::authenticated_http(b"peer-status-fixture");
        let access_events = || {
            vault
                .local_audit_query_objects()
                .expect("flush and query audit")
                .into_iter()
                .flat_map(|(_, bytes)| {
                    vault
                        .decode_audit_segment(&bytes)
                        .expect("decode audit")
                        .events
                })
                .filter(|event| {
                    !matches!(
                        event.operation,
                        AuditOperation::AuditQuery | AuditOperation::AuditControl
                    )
                })
                .count()
        };
        let before = access_events();
        for cached_owner in [true, false] {
            state.sync_state.lock().await.peer_vault =
                cached_owner.then(|| std::sync::Arc::new(vault.clone()));
            let status = context
                .scope(get_sync_status(State(state.clone())))
                .await
                .expect("read operational status");
            assert!(status.0.peers.is_empty());
            assert_eq!(access_events(), before, "cached owner: {cached_owner}");
        }
        context
            .run(|| vault.local_sync_peers())
            .expect("ordinary configuration read");
        assert!(access_events() > before);
    }

    #[test]
    fn only_a_relayed_peer_rebinds_a_direct_only_node() {
        let relay = RelayConfig::default_relay();
        let direct = RelayConfig::no_relay();
        assert!(needs_relay_rebind(true, Some(&relay), false));
        assert!(!needs_relay_rebind(true, Some(&relay), true));
        assert!(!needs_relay_rebind(true, Some(&direct), false));
        assert!(!needs_relay_rebind(false, Some(&relay), false));
        assert!(!needs_relay_rebind(true, None, false));
    }
}

#[cfg(all(test, feature = "sync"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod lifecycle_tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use cipherfs::core::{
        Vault,
        index::StoreId,
        storage::{StoreConfig, StoreLocation},
    };
    use tower::ServiceExt;

    fn state(path: &std::path::Path) -> AppState {
        let vault = Vault::create(path, "password").unwrap();
        vault
            .add_store(StoreConfig {
                creation_layout: None,
                name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                credential_ref: None,
                id: StoreId::random(),
                location: StoreLocation::Directory {
                    cloud_folder: false,
                    path: path.parent().unwrap().join("store"),
                },
            })
            .unwrap();
        let state = AppState {
            vault_path: path.to_owned(),
            vault: std::sync::Arc::new(tokio::sync::Mutex::new(Some(vault))),
            auth_session: std::sync::Arc::new(tokio::sync::Mutex::new(Some(
                "admitted-session".into(),
            ))),
            auth_lifecycle: Default::default(),
            local_api: Default::default(),
            uploads: Default::default(),
            jwt_secret: agent_first_data::secret::SecretString::new("fixture-jwt-key"),
            sync_state: Default::default(),
        };
        let _ = crate::serve::create_router(state.clone());
        state
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn logout_revokes_promptly_and_drains_an_admitted_background_setup() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let state = state(&path);
        let (ready, admitted) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let setup_state = state.clone();
        let setup = tokio::spawn(async move {
            ensure_background_setup(
                &setup_state,
                #[cfg(feature = "iroh-p2p")]
                None,
                #[cfg(feature = "iroh-p2p")]
                false,
                Some("admitted-session".into()),
                async move {
                    ready.send(()).unwrap();
                    released.await.unwrap();
                },
            )
            .await
        });
        admitted.await.unwrap();
        let logout_state = state.clone();
        let logout =
            tokio::spawn(async move { crate::serve::auth::logout(State(logout_state)).await });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while state.auth_session.lock().await.is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("logout waited for setup before revoking its token");
        let token = crate::serve::auth::jwt::encode(
            &crate::serve::auth::jwt::JWTClaims {
                sub: "admitted-session".into(),
                exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
            },
            state.jwt_secret.expose_secret(),
        )
        .unwrap();
        let response = crate::serve::create_router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/api/v1/vault/status")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            !logout.is_finished(),
            "logout finished while setup still retained a Vault clone"
        );
        release.send(()).unwrap();
        assert!(
            setup.await.unwrap().is_err(),
            "revoked setup installed a background service"
        );
        let _ = logout.await.unwrap().unwrap();
        assert!(state.sync_state.lock().await.background.is_none());
        Vault::open(&path, "password")
            .expect("completed logout retained a setup Vault clone")
            .close()
            .unwrap();
    }

    #[tokio::test]
    async fn progress_snapshot_does_not_wait_for_core_business_slot() {
        let root = tempfile::tempdir().unwrap();
        let state = state(&root.path().join("vault"));
        let held = state.vault.lock().await;
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            get_sync_progress(State(state.clone())),
        )
        .await
        .unwrap();
        assert_eq!(response.0["stores"], json!([]));
        drop(held);
        state.vault.lock().await.take().unwrap().close().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn queued_resume_cannot_attach_to_a_replacement_session() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let state = state(&path);
        *state.auth_session.lock().await = Some("replacement-session".into());
        resume_background_for_session(state.clone(), Some("admitted-session".into())).await;
        let activity = state.sync_state.lock().await;
        assert!(activity.background.is_none());
        assert!(activity.last_error.is_none());
        drop(activity);
        state.vault.lock().await.take().unwrap().close().unwrap();
        Vault::open(&path, "password").unwrap().close().unwrap();
    }
}
