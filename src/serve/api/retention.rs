//! Shared retention, explicit purges and retirement cancellation.

use super::types::{CancelRetirementRequest, PurgeRequest, RetentionSettings, RetirementEntry};
use crate::serve::{AppState, error::AppError};
use axum::{Json, extract::State};
use cipherfs::core::{RetentionPolicy, RetirementId, RetirementState, Vault, VersionId};
use serde_json::{Value, json};

async fn with_vault<T: Send + 'static>(
    state: AppState,
    work: impl FnOnce(&Vault) -> Result<T, AppError> + Send + 'static,
) -> Result<Json<T>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        work(vault).map(Json)
    })
    .await
    .map_err(|_| AppError::Internal("Retention worker failed".into()))?
}

fn settings(p: RetentionPolicy) -> RetentionSettings {
    RetentionSettings {
        version_max_age_ms: p.version_max_age_ms,
        trash_max_age_ms: p.trash_max_age_ms,
        min_versions_per_file: p.min_versions_per_file,
        grace_ms: p.grace_ms,
        local_drop_margin_ms: p.local_drop_margin_ms,
        store_gc_delay_ms: p.store_gc_delay_ms,
    }
}

pub async fn show(State(state): State<AppState>) -> Result<Json<RetentionSettings>, AppError> {
    with_vault(state, |v| Ok(settings(v.retention_policy()?))).await
}

pub async fn set(
    State(state): State<AppState>,
    Json(p): Json<RetentionSettings>,
) -> Result<Json<RetentionSettings>, AppError> {
    with_vault(state, move |v| {
        v.set_retention_policy(RetentionPolicy {
            version_max_age_ms: p.version_max_age_ms,
            trash_max_age_ms: p.trash_max_age_ms,
            min_versions_per_file: p.min_versions_per_file,
            grace_ms: p.grace_ms,
            local_drop_margin_ms: p.local_drop_margin_ms,
            store_gc_delay_ms: p.store_gc_delay_ms,
        })?;
        Ok(p)
    })
    .await
}

pub async fn list(State(state): State<AppState>) -> Result<Json<Vec<RetirementEntry>>, AppError> {
    with_vault(state, |v| {
        v.maintain_retirements()?;
        Ok(v.retirements()?
            .into_iter()
            .map(|r| RetirementEntry {
                id: r.id.to_string(),
                targets: r.targets.iter().map(|v| v.to_string()).collect(),
                rejected_targets: r.rejected_targets.iter().map(|v| v.to_string()).collect(),
                origin_device: r.origin_device.to_string(),
                reason: r.reason.as_str().into_owned(),
                state: match r.state {
                    RetirementState::Pending => "pending",
                    RetirementState::Cancelled => "cancelled",
                    RetirementState::Effective => "effective",
                }
                .into(),
                pending_since_epoch_ms: r.pending_since_epoch_ms,
                effect_epoch_ms: r.effect_epoch_ms,
                local_drop_epoch_ms: r.local_drop_epoch_ms,
                store_gc_epoch_ms: r.store_gc_epoch_ms,
            })
            .collect())
    })
    .await
}

pub async fn cancel(
    State(state): State<AppState>,
    Json(request): Json<CancelRetirementRequest>,
) -> Result<Json<Value>, AppError> {
    let id = cipherfs::core::normalize_id_input(&request.id)
        .parse::<RetirementId>()
        .map_err(|_| AppError::BadRequest("Invalid retirement identity".into()))?;
    with_vault(state, move |v| {
        v.cancel_retirement(&id)?;
        Ok(json!({"id": id.to_string(), "state": "cancelled"}))
    })
    .await
}

fn proposal(id: Option<RetirementId>) -> Value {
    json!({"retirement_id": id.map(|id| id.to_string()), "state": "pending"})
}

pub async fn purge_trash(
    State(state): State<AppState>,
    Json(request): Json<PurgeRequest>,
) -> Result<Json<Value>, AppError> {
    with_vault(state, move |v| {
        Ok(proposal(v.purge_trash(&request.target)?))
    })
    .await
}

pub async fn purge_history(
    State(state): State<AppState>,
    Json(request): Json<PurgeRequest>,
) -> Result<Json<Value>, AppError> {
    with_vault(state, move |v| {
        Ok(proposal(v.purge_history(&request.target)?))
    })
    .await
}

pub async fn purge_version(
    State(state): State<AppState>,
    Json(request): Json<PurgeRequest>,
) -> Result<Json<Value>, AppError> {
    let version = cipherfs::core::normalize_id_input(&request.target)
        .parse::<VersionId>()
        .map_err(|_| AppError::BadRequest("Invalid version identity".into()))?;
    with_vault(state, move |v| Ok(proposal(v.purge_version(&version)?))).await
}
