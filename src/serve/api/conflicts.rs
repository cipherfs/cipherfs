//! Shared conflict heads and atomic resolution.

use super::types::{ConflictHead, ConflictInfo, KeepAndRenameRequest, ResolveConflictRequest};
use crate::serve::{AppState, error::AppError};
use axum::{
    Json,
    extract::{Query, State},
};
use cipherfs::core::{ConflictKind, VersionId};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
pub struct ConflictQuery {
    #[serde(default)]
    pub prefix: String,
}

pub async fn list_conflicts(
    State(state): State<AppState>,
    Query(query): Query<ConflictQuery>,
) -> Result<Json<Vec<ConflictInfo>>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        let conflicts = vault
            .conflicts(&query.prefix)?
            .into_iter()
            .map(conflict_info)
            .collect();
        Ok(Json(conflicts))
    })
    .await
    .map_err(|_| AppError::Internal("Conflict worker failed".into()))?
}

pub(in crate::serve) fn conflict_info(conflict: cipherfs::core::ConflictInfo) -> ConflictInfo {
    ConflictInfo {
        path: conflict.path,
        kind: match conflict.kind {
            ConflictKind::Version => "version",
            ConflictKind::Path => "path",
        }
        .into(),
        heads: conflict
            .heads
            .into_iter()
            .map(|head| ConflictHead {
                file: head.file.to_string(),
                version: head.version.to_string(),
                origin_device: head.origin_device.to_string(),
                origin_name: head.origin_name,
                time_epoch_ms: head.time_ms,
                is_tombstone: head.is_tombstone,
            })
            .collect(),
    }
}

pub async fn resolve_conflict(
    State(state): State<AppState>,
    Json(request): Json<ResolveConflictRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let keep = cipherfs::core::normalize_id_input(&request.keep)
        .parse::<VersionId>()
        .map_err(|_| AppError::BadRequest("Invalid head version identity".into()))?;
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        let version = vault.resolve_conflict(&request.path, &keep)?;
        Ok(Json(
            json!({"status": "resolved", "version": version.to_string()}),
        ))
    })
    .await
    .map_err(|_| AppError::Internal("Conflict resolution worker failed".into()))?
}

pub async fn keep_and_rename(
    State(state): State<AppState>,
    Json(request): Json<KeepAndRenameRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let keep = cipherfs::core::normalize_id_input(&request.keep)
        .parse::<VersionId>()
        .map_err(|_| AppError::BadRequest("Invalid head version identity".into()))?;
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        let version =
            vault.keep_and_rename_head(&request.path, &keep, &request.destination_path)?;
        Ok(Json(
            json!({"status": "resolved", "version": version.to_string()}),
        ))
    })
    .await
    .map_err(|_| AppError::Internal("Conflict rename worker failed".into()))?
}
