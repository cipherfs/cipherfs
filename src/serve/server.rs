//! # CipherFS Web Server Implementation
//!
//! Web interface server implementation based on Axum.

use axum::{
    Router,
    routing::{delete, get, post},
};
use cipherfs::core::Vault;
use http::header::HeaderValue;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;
use tower::ServiceBuilder;
use tower_http::{
    compression::CompressionLayer,
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};

use crate::serve::api::sync::InternalSyncState;
use crate::serve::api::{
    conflicts, devices, files, policy, retention, settings, storage, sync, vault, versions,
};
use crate::serve::auth;

/// Application state
#[derive(Clone)]
pub struct AppState {
    pub vault_path: PathBuf,
    pub vault: Arc<Mutex<Option<Vault>>>,
    pub jwt_secret: agent_first_data::secret::SecretString,
    /// Identity of the active revocable bearer session.
    pub auth_session: Arc<Mutex<Option<String>>>,
    /// Serialize authentication changes through session revocation and database close.
    pub auth_lifecycle: Arc<Mutex<()>>,
    /// Cancellation and lifetime tracking for request and encrypted upload staging.
    pub uploads: Arc<auth::uploads::UploadRegistry>,
    pub sync_state: Arc<Mutex<InternalSyncState>>,
    /// Private local transport bound to the current unlocked owner lease.
    pub local_api: crate::serve::local_api::LocalApiSlot,
}

impl AppState {
    /// Native applications supply a bounded keychain provider. Each successful
    /// login creates a fresh revocable context; no implicit ENV fallback is added.
    #[cfg(feature = "sync")]
    pub fn new_with_provider(
        vault_path: PathBuf,
        provider: Arc<dyn cipherfs::sync::CredentialProvider>,
    ) -> Self {
        Self {
            local_api: crate::serve::local_api::LocalApiSlot::with_provider(provider),
            ..Self::new(vault_path)
        }
    }
    /// Explicit application-local policy. Existing public AppState literals and
    /// password/login JSON remain unchanged; limits never come from a peer.
    pub fn new_with_options(
        vault_path: PathBuf,
        options: cipherfs::core::LocalArtifactOptions,
    ) -> Self {
        Self {
            local_api: crate::serve::local_api::LocalApiSlot::with_options(options),
            ..Self::new(vault_path)
        }
    }
    #[cfg(feature = "sync")]
    pub fn new_with_provider_and_options(
        vault_path: PathBuf,
        provider: Arc<dyn cipherfs::sync::CredentialProvider>,
        options: cipherfs::core::LocalArtifactOptions,
    ) -> Self {
        Self {
            local_api: crate::serve::local_api::LocalApiSlot::with_provider_and_options(
                provider, options,
            ),
            ..Self::new(vault_path)
        }
    }
    pub fn artifact_options(&self) -> cipherfs::core::LocalArtifactOptions {
        self.local_api.artifact_options()
    }
    /// Closed process state with an ephemeral session signing secret.
    pub fn new(vault_path: PathBuf) -> Self {
        Self {
            vault_path,
            vault: Default::default(),
            jwt_secret: agent_first_data::secret::SecretString::new(format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            )),
            auth_session: Default::default(),
            auth_lifecycle: Default::default(),
            uploads: Default::default(),
            sync_state: Default::default(),
            local_api: Default::default(),
        }
    }
}

/// CORS configuration
///
/// Configure allowed origins based on environment.
/// For production, set the CIPHERFS_ALLOWED_ORIGINS environment variable
/// with comma-separated list of allowed origins.
fn create_cors_layer() -> CorsLayer {
    // In production, use specific origins from environment variable
    // For development, allow localhost
    if let Ok(origins) = std::env::var("CIPHERFS_ALLOWED_ORIGINS") {
        let allowed_origins: Vec<HeaderValue> = origins
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        CorsLayer::new().allow_origin(allowed_origins)
    } else {
        // Development mode: allow common localhost origins
        CorsLayer::new()
            .allow_origin([
                HeaderValue::from_static("http://localhost:3000"),
                HeaderValue::from_static("http://localhost:8000"),
                HeaderValue::from_static("http://localhost:8080"),
                HeaderValue::from_static("http://127.0.0.1:3000"),
                HeaderValue::from_static("http://127.0.0.1:8000"),
                HeaderValue::from_static("http://127.0.0.1:8080"),
            ])
            .allow_methods(Any)
            .allow_headers(Any)
    }
}

/// Create application Router (for testing and main server)
pub fn create_router(state: AppState) -> Router {
    create_router_without_status(state.clone())
        .route(
            "/health",
            get(crate::serve::api::recovery::health).with_state(state.clone()),
        )
        .route(
            "/ready",
            get(crate::serve::api::recovery::ready).with_state(state),
        )
}

pub(in crate::serve) fn create_router_without_status(state: AppState) -> Router {
    if let Ok(vault) = state.vault.try_lock() {
        if let Some(vault) = vault.as_ref() {
            state.local_api.observe_audit_owner(vault);
        }
    }
    #[cfg(feature = "sync")]
    if let (Ok(session), Ok(vault)) = (state.auth_session.try_lock(), state.vault.try_lock()) {
        if vault.as_ref().and_then(Vault::try_is_unlocked) == Some(true) {
            if let Some(session) = session.as_ref() {
                state
                    .local_api
                    .credentials
                    .bootstrap_existing(session.clone());
            }
        }
    }
    // Build API routes
    let api_routes = Router::new()
        // Authentication related
        .route("/auth/logout", post(auth::logout))
        .route("/auth/change-password", post(auth::change_password))
        .route("/seal", post(auth::sealing::seal))
        .route("/objects", get(files::list_objects))
        .route(
            "/objects/{key}",
            get(files::get_object)
                .head(files::head_object)
                .put(files::put_object)
                .delete(files::delete_object)
                .layer(axum::extract::DefaultBodyLimit::disable()),
        )
        // File operations
        .route(
            "/files",
            get(files::list_files).post(files::create_directory),
        )
        .route("/files/directory", post(files::create_directory))
        .route(
            "/files/file",
            get(files::get_file_by_query)
                .put(files::upload_file_by_query)
                .delete(files::delete_file_by_body),
        )
        .route("/files/info", get(files::get_file_info_by_query))
        .route(
            "/files/attributes",
            get(files::get_attributes)
                .put(files::set_attribute)
                .delete(files::remove_attribute),
        )
        .route(
            "/files/upload",
            post(files::upload_file_multipart).layer(axum::extract::DefaultBodyLimit::disable()),
        )
        .route("/files/move", post(files::move_file_frontend))
        .route("/files/copy", post(files::copy_file_frontend))
        .route("/files/{path}/versions/{id}", get(files::get_head_content))
        .route("/files/batch", post(files::batch_operation))
        .route("/files/search", post(files::search_files))
        // Vault operations
        .route("/vault/status", get(vault::status))
        .route("/vault/info", get(vault::info))
        .route("/vault/store-objects", get(vault::store_objects))
        .route("/vault/format", get(vault::format))
        .route("/vault/stats", get(vault::stats))
        .route("/vault/lock", post(auth::logout))
        .route("/vault/recovery-key", post(auth::set_up_recovery_key))
        // Shared version history
        .route("/policy", get(policy::show).put(policy::set))
        .route("/recovery/claims", get(crate::serve::api::recovery::claims))
        .route("/recovery/claim", post(crate::serve::api::recovery::claim))
        .route(
            "/recovery/accept",
            post(crate::serve::api::recovery::accept),
        )
        .route(
            "/recovery/object",
            post(crate::serve::api::recovery::object),
        )
        .route(
            "/recovery/activate",
            post(crate::serve::api::recovery::activate),
        )
        .route(
            "/recovery/notice-mode",
            axum::routing::put(crate::serve::api::recovery::notice_mode),
        )
        .route("/retention", get(retention::show).put(retention::set))
        .route("/retention/retirements", get(retention::list))
        .route("/retention/retirements/cancel", post(retention::cancel))
        .route("/retention/trash/purge", post(retention::purge_trash))
        .route("/retention/history/purge", post(retention::purge_history))
        .route("/retention/version/purge", post(retention::purge_version))
        .route("/trash", get(crate::serve::api::trash::list))
        .route("/trash/restore", post(crate::serve::api::trash::restore))
        .route("/versions", get(versions::get_file_versions))
        .route("/versions/restore", post(versions::restore_version))
        .route("/conflicts", get(conflicts::list_conflicts))
        .route("/conflicts/resolve", post(conflicts::resolve_conflict))
        .route(
            "/conflicts/keep-and-rename",
            post(conflicts::keep_and_rename),
        )
        // Sync
        .route("/sync/status", get(sync::get_sync_status))
        .route("/sync/progress", get(sync::get_sync_progress))
        .route(
            "/diagnostics/performance",
            get(crate::serve::api::diagnostics::performance),
        )
        .route("/sync/node-addr", get(sync::get_node_address))
        .route("/sync/start", post(sync::start_sync))
        .route("/sync/directory-stores", post(sync::add_directory_store))
        .route("/sync/peer", post(sync::add_peer))
        .route(
            "/sync/peer/{id}",
            get(sync::get_peer).delete(sync::remove_peer),
        )
        // P2P sync
        // Storage
        .route(
            "/storage/pools",
            get(storage::get_storage_pools).post(storage::add_storage_pool),
        )
        .route("/storage/pools/{id}", delete(storage::remove_storage_pool))
        // Devices and safe removal
        .route("/devices", get(devices::list_devices))
        .route("/devices/revoke", post(devices::revoke_device))
        .route("/devices/pairing/start", post(devices::pairing_start))
        .route("/devices/pairing/confirm", post(devices::pairing_confirm))
        .route("/devices/pairing/cancel", post(devices::pairing_cancel))
        .route("/safe-to-remove", get(devices::safe_to_remove))
        // Settings
        .route("/settings", get(settings::get_settings))
        .route(
            "/settings/device",
            get(devices::get_device_settings).put(devices::update_device_settings),
        );
    let api_routes = crate::serve::api::local_pages::register_routes(
        crate::serve::api::local_commands::register_routes(api_routes),
    )
    .route("/local/head", get(files::get_head_content_by_query))
    .route("/local/read", get(files::get_local_file_range));
    #[cfg(feature = "sync")]
    let api_routes = crate::serve::api::local_credentials::register_routes(api_routes);
    #[cfg(feature = "sync")]
    let api_routes = crate::serve::api::server_api::register_routes(api_routes);
    let api_routes = crate::serve::api::audit::register_routes(api_routes);
    // Inside session checks: successful mutations wake configured peers and stores.
    #[cfg(feature = "sync")]
    let api_routes = api_routes.route_layer(axum::middleware::from_fn_with_state(
        state.clone(),
        sync::notify_after_mutation,
    ));
    let api_routes = api_routes
        .route("/local/mount", post(crate::serve::owner_mount::mount))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ))
        .route("/auth/login", post(auth::login))
        .route("/unseal", post(auth::sealing::unseal))
        .route("/vault/unlock", post(auth::unlock))
        .route("/vault/reset-password", post(auth::reset_password))
        .fallback(|| async {
            crate::serve::error::AppError::NotFound("API route not found".into())
        });

    Router::new()
        .nest("/api/v1", api_routes)
        // Middleware
        .layer(
            ServiceBuilder::new()
                .layer(
                    TraceLayer::new_for_http().make_span_with(|request: &http::Request<_>| {
                        let route = request
                            .extensions()
                            .get::<axum::extract::MatchedPath>()
                            .map(axum::extract::MatchedPath::as_str)
                            .unwrap_or("<unmatched>");
                        tracing::debug_span!("http_request", method = %request.method(), route)
                    }),
                )
                .layer(create_cors_layer())
                .layer(CompressionLayer::new()),
        )
        .with_state(state)
}
