//! Shared version history: every write, move and delete is a version.

pub use super::types::{RestoreVersionRequest, VersionInfo};
use crate::serve::{AppState, error::AppError};
use axum::{
    Json,
    extract::{Query, State},
};
use cipherfs::core::VersionId;
use serde_json::json;

#[derive(serde::Deserialize)]
pub struct VersionQuery {
    pub path: String,
}

pub(in crate::serve) fn version_info(
    version: cipherfs::core::VersionInfo,
) -> Result<VersionInfo, AppError> {
    let timestamp = i64::try_from(version.time_ms)
        .ok()
        .and_then(crate::timestamp::rfc3339_millis)
        .ok_or_else(|| AppError::Internal("Invalid version timestamp".into()))?;
    Ok(VersionInfo {
        version: version.version.to_string(),
        path: version.path,
        timestamp,
        size: version.size_bytes,
        origin_device: version.origin_device.to_string(),
        origin_name: version.origin_name,
        is_tombstone: version.is_tombstone,
        is_current: version.is_current,
    })
}

/// Every version of the file at `path`, newest first.
pub async fn get_file_versions(
    State(state): State<AppState>,
    Query(query): Query<VersionQuery>,
) -> Result<Json<Vec<VersionInfo>>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        let versions = vault
            .file_history(&query.path)?
            .into_iter()
            .map(version_info)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Json(versions))
    })
    .await
    .map_err(|_| AppError::Internal("Version worker failed".into()))?
}

/// Restore a version as a new version of its file; no content is re-uploaded.
pub async fn restore_version(
    State(state): State<AppState>,
    Json(req): Json<RestoreVersionRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let version = cipherfs::core::normalize_id_input(&req.version)
        .parse::<VersionId>()
        .map_err(|_| AppError::BadRequest("Invalid version identity".into()))?;
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        let restored = vault.restore_version(&version)?;
        Ok(Json(
            json!({"status": "restored", "version": restored.to_string()}),
        ))
    })
    .await
    .map_err(|_| AppError::Internal("Restore worker failed".into()))?
}
