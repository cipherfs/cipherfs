//! Shared management policy.

use super::types::{VaultPolicySettings, VaultPolicyUpdate};
use crate::serve::{AppState, error::AppError};
use axum::{Json, extract::State};
use cipherfs::core::VaultPolicy;

fn settings(policy: VaultPolicy) -> VaultPolicySettings {
    VaultPolicySettings {
        key_epoch_rotation_ms: policy.key_epoch_rotation_ms,
        recovery_notice_ms: policy.recovery_notice_ms,
        time_epoch_ms: 0,
        local_only_patterns: policy.local_only_patterns,
        local_only_rule_files: policy.local_only_rule_files,
    }
}

async fn access(
    state: AppState,
    update: Option<VaultPolicyUpdate>,
) -> Result<Json<VaultPolicySettings>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        if let Some(update) = update {
            let mut policy = vault.vault_policy()?;
            policy.key_epoch_rotation_ms = update.key_epoch_rotation_ms;
            policy.recovery_notice_ms = update.recovery_notice_ms;
            if let Some(patterns) = update.local_only_patterns {
                policy.local_only_patterns = patterns;
            }
            if let Some(rule_files) = update.local_only_rule_files {
                policy.local_only_rule_files = rule_files;
            }
            vault
                .set_vault_policy(policy)
                .map_err(|error| match error {
                    cipherfs::core::Error::PermissionDenied(_) => {
                        AppError::Forbidden("Management authority required".into())
                    }
                    error => AppError::from(error),
                })?;
        }
        Ok(Json(settings(vault.vault_policy()?)))
    })
    .await
    .map_err(|_| AppError::Internal("Policy worker failed".into()))?
}

pub async fn show(State(state): State<AppState>) -> Result<Json<VaultPolicySettings>, AppError> {
    access(state, None).await
}

pub async fn set(
    State(state): State<AppState>,
    Json(update): Json<VaultPolicyUpdate>,
) -> Result<Json<VaultPolicySettings>, AppError> {
    access(state, Some(update)).await
}
