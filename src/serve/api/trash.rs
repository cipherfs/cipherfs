//! Authenticated service adapters for Core's shared trash view.
use crate::serve::{AppError, AppState};
use axum::{
    Json,
    extract::{Query, State},
};
use cipherfs::protocol::{TrashEntry, TrashRestoreResult};
use serde::Deserialize;

#[derive(Default, Deserialize)]
pub struct Prefix {
    #[serde(default)]
    pub prefix: String,
}

pub async fn list(
    State(state): State<AppState>,
    Query(query): Query<Prefix>,
) -> Result<Json<Vec<TrashEntry>>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        Ok(Json(
            vault
                .list_trash(&query.prefix)?
                .into_iter()
                .map(|entry| TrashEntry {
                    path: entry.path,
                    kind: match entry.kind {
                        cipherfs::core::EntryKind::File => "file",
                        cipherfs::core::EntryKind::Directory => "directory",
                    }
                    .into(),
                    file_count: entry.file_count,
                    size_bytes: entry.size_bytes,
                    deleted_at_epoch_ms: entry.deleted_ms,
                })
                .collect(),
        ))
    })
    .await
    .map_err(|_| AppError::Internal("Trash worker failed".into()))?
}

pub async fn restore(
    State(state): State<AppState>,
    Json(query): Json<Prefix>,
) -> Result<Json<TrashRestoreResult>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        let result = vault.restore_trash_prefix(&query.prefix)?;
        Ok(Json(TrashRestoreResult {
            restored: result.restored,
            skipped_occupied: result.skipped_occupied,
        }))
    })
    .await
    .map_err(|_| AppError::Internal("Trash worker failed".into()))?
}
