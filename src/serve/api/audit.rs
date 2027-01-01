//! Authenticated audit controls and bounded file/device queries reuse Core/Sync.
use crate::serve::{AppError, AppState};
use axum::{
    Json, Router,
    extract::State,
    routing::{get, post},
};
use cipherfs::core::{
    Vault,
    audit::{AuditConfig, AuditOperationalStatus, AuditQuery, AuditQueryCursor, AuditQueryPage},
};
use serde::{Deserialize, Serialize};

/// Closed query intent; continuations refer only to verified local snapshots.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuditRequest {
    /// Build a verified finite file or device view from all configured stores.
    Query { query: AuditQuery },
    /// Continue an encrypted, short-lived local snapshot.
    Page {
        cursor: AuditQueryCursor,
        limit_count: usize,
    },
}
pub(in crate::serve) fn register_routes(router: Router<AppState>) -> Router<AppState> {
    router
        .route("/audit/status", get(status))
        .route("/audit/config", get(config).put(set_config))
        .route("/audit/query", post(query))
        .route("/audit/flush", post(flush))
        .route("/audit/cache", axum::routing::delete(clear_cache))
        .route("/audit/cleanup", post(cleanup))
}
async fn worker<T: Send + 'static>(
    state: AppState,
    action: impl FnOnce(&Vault) -> Result<T, AppError> + Send + 'static,
) -> Result<Json<T>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let vault = state
            .vault
            .blocking_lock()
            .as_ref()
            .cloned()
            .ok_or(AppError::Sealed)?;
        action(&vault).map(Json)
    })
    .await
    .map_err(|_| AppError::Internal("Audit operation worker failed".into()))?
}
pub async fn status(
    State(state): State<AppState>,
) -> Result<Json<AuditOperationalStatus>, AppError> {
    worker(state, |v| {
        if v.try_is_unlocked() == Some(true) {
            let _ = v.audit_status();
        }
        Ok(v.audit_operational_status())
    })
    .await
}
pub async fn config(State(state): State<AppState>) -> Result<Json<AuditConfig>, AppError> {
    worker(state, |v| Ok(v.audit_config()?)).await
}
pub async fn set_config(
    State(state): State<AppState>,
    Json(config): Json<AuditConfig>,
) -> Result<Json<AuditConfig>, AppError> {
    worker(state, move |v| {
        v.set_audit_config(config.clone())?;
        Ok(config)
    })
    .await
}
pub async fn flush(State(state): State<AppState>) -> Result<Json<()>, AppError> {
    worker(state, |v| Ok(v.flush_audit()?)).await
}
pub async fn clear_cache(State(state): State<AppState>) -> Result<Json<()>, AppError> {
    worker(state, |v| Ok(v.clear_audit_query_cache()?)).await
}
pub async fn query(
    State(state): State<AppState>,
    Json(request): Json<AuditRequest>,
) -> Result<Json<AuditQueryPage>, AppError> {
    #[cfg(feature = "sync")]
    let credentials = crate::serve::credentials::request_credentials()?;
    worker(state, move |vault| {
        let result = match request {
            AuditRequest::Page {
                cursor,
                limit_count,
            } => vault.query_audit_page(cursor, limit_count)?,
            AuditRequest::Query { query } => {
                #[cfg(feature = "sync")]
                {
                    let stores =
                        cipherfs::sync::configured_background_stores_with_credential_context(
                            vault,
                            credentials.context.clone(),
                        )
                        .map_err(|_| {
                            AppError::Internal("Audit store configuration unavailable".into())
                        })?;
                    for target in &stores {
                        credentials.track(&target.store)?;
                    }
                    cipherfs::sync::query_audit(vault, &stores, query).map_err(
                        |error| match error {
                            cipherfs::sync::SyncEngineError::Core(error) => AppError::from(error),
                            _ => AppError::Internal("Audit store query unavailable".into()),
                        },
                    )?
                }
                #[cfg(not(feature = "sync"))]
                {
                    if !vault.stores()?.is_empty() {
                        return Err(AppError::Unsupported(
                            "Configured audit stores require sync support".into(),
                        ));
                    }
                    let objects = vault
                        .local_audit_query_objects()?
                        .into_iter()
                        .map(|(_, bytes)| bytes)
                        .collect();
                    vault.query_audit_objects(query, objects)?
                }
            }
        };
        Ok(result)
    })
    .await
}

/// An explicit store/device retention round; callers cannot supply a clock or retention age.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupRequest {
    pub store_id: cipherfs::core::StoreId,
    pub device_id: cipherfs::core::DeviceId,
    pub limit_count: usize,
}
pub async fn cleanup(
    State(state): State<AppState>,
    Json(request): Json<CleanupRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    #[cfg(feature = "sync")]
    {
        let credentials = crate::serve::credentials::request_credentials()?;
        worker(state, move |vault| {
            let config = vault
                .stores()?
                .into_iter()
                .find(|s| s.id == request.store_id)
                .ok_or_else(|| AppError::BadRequest("Unknown audit cleanup store".into()))?;
            let store = cipherfs::sync::stores::open_store_for_vault_with_credential_context(
                vault,
                &config.location,
                Some(config.id),
                credentials.context.clone(),
            )
            .map_err(|_| AppError::Internal("Audit cleanup store unavailable".into()))?;
            credentials.track(&store)?;
            let report = cipherfs::sync::cleanup_audit(
                vault,
                store.as_ref(),
                config.id,
                request.device_id,
                request.limit_count,
            )
            .map_err(|error| match error {
                cipherfs::sync::SyncEngineError::Core(error) => AppError::from(error),
                cipherfs::sync::SyncEngineError::Transport(
                    cipherfs::sync::ObjectStoreError::HttpStatus {
                        status_code: 401 | 403,
                    },
                ) => AppError::Forbidden("Audit cleanup requires delete permission".into()),
                _ => AppError::Internal("Audit cleanup transport unavailable".into()),
            })?;
            serde_json::to_value(report)
                .map_err(|_| AppError::Internal("Audit cleanup report encoding failed".into()))
        })
        .await
    }
    #[cfg(not(feature = "sync"))]
    {
        let _ = (state, request);
        Err(AppError::Unsupported(
            "Audit cleanup requires sync support".into(),
        ))
    }
}
