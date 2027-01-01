//! Authenticated reversible key transitions without releasing owner discovery.
use super::{LoginResponse, drain_session, issue_session, resume_background};
use crate::serve::{AppError, AppState};
use agent_first_data::secret::SecretString;
use axum::{Extension, Json, extract::State};
use serde::Deserialize;

/// No secret values are retained in owner configuration.
#[cfg(feature = "sync")]
#[derive(Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AutoUnsealConfig {
    Password {
        credential_ref: cipherfs::core::storage::CredentialReference,
    },
    Key {
        source_id: String,
        credential_ref: cipherfs::core::storage::CredentialReference,
    },
}

#[cfg(feature = "sync")]
pub(in crate::serve) struct ConfiguredUnlock {
    pub(in crate::serve) sources:
        std::sync::Arc<cipherfs::sync::credential_sources::SecretSourceRegistry>,
    pub(in crate::serve) config: AutoUnsealConfig,
}

#[cfg(feature = "sync")]
impl ConfiguredUnlock {
    pub(in crate::serve) fn unlock(&self, vault: &cipherfs::core::Vault) -> Result<(), AppError> {
        let reference = match &self.config {
            AutoUnsealConfig::Password { credential_ref }
            | AutoUnsealConfig::Key { credential_ref, .. } => credential_ref,
        };
        let secret = self
            .sources
            .resolve(reference)
            .map_err(|_| AppError::Sealed)?;
        match &self.config {
            AutoUnsealConfig::Password { .. } => {
                let password = std::str::from_utf8(&secret).map_err(|_| AppError::Sealed)?;
                vault
                    .unseal_with_password(password)
                    .map_err(|_| AppError::Sealed)?;
            }
            AutoUnsealConfig::Key { source_id, .. } => {
                let key = zeroize::Zeroizing::new(
                    <[u8; 32]>::try_from(secret.as_slice()).map_err(|_| AppError::Sealed)?,
                );
                vault
                    .unseal_with_unlock_key(source_id, &key)
                    .map_err(|_| AppError::Sealed)?;
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::serve) enum UnsealRequest {
    Password { password_secret: SecretString },
    Recovery { recovery_key_secret: SecretString },
    Configured,
}

/// Establish discovery before any secret lookup, including failed startup retries.
pub(in crate::serve) async fn start_sealed_owner(state: &AppState) -> Result<(), AppError> {
    let worker = state.clone();
    crate::serve::credentials::spawn_session_worker(move || {
        let mut slot = worker.vault.blocking_lock();
        if slot.is_none() {
            *slot = Some(cipherfs::core::Vault::open_sealed(&worker.vault_path)?);
        }
        let local_api = worker.local_api.upgrade()?;
        let mut local = local_api.blocking_lock();
        if local.is_none() {
            let vault = slot.as_ref().ok_or(AppError::Sealed)?;
            *local = Some(crate::serve::local_api::start(&worker, vault)?);
        }
        Ok::<_, AppError>(())
    })
    .await
    .map_err(|_| AppError::Internal("Owner startup worker failed".into()))?
}

pub(in crate::serve) async fn unseal(
    State(state): State<AppState>,
    local: Option<Extension<crate::serve::local_api::AuthenticatedLocal>>,
    Json(request): Json<UnsealRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    if matches!(request, UnsealRequest::Configured) && local.is_none() {
        return Err(AppError::Forbidden(
            "Configured unseal requires the private owner transport".into(),
        ));
    }
    apply_unseal(state, request).await
}

pub(in crate::serve) async fn apply_unseal(
    state: AppState,
    request: UnsealRequest,
) -> Result<Json<LoginResponse>, AppError> {
    crate::serve::credentials::spawn_session_job(async move {
        let _lifecycle = state.auth_lifecycle.lock().await;
        if state.local_api.is_closing() {
            return Err(AppError::Unauthorized("Vault owner is closing".into()));
        }
        start_sealed_owner(&state).await?;
        let worker = state.clone();
        crate::serve::credentials::spawn_session_worker(move || {
            // External providers run without a Core or application vault mutex.
            let vault = worker
                .vault
                .blocking_lock()
                .as_ref()
                .cloned()
                .ok_or(AppError::Sealed)?;
            match request {
                UnsealRequest::Password { password_secret } => {
                    vault
                        .unseal_with_password(password_secret.expose_secret())
                        .map_err(|_| AppError::Unauthorized("Invalid unseal proof".into()))?;
                }
                UnsealRequest::Recovery {
                    recovery_key_secret,
                } => {
                    let key =
                        cipherfs::core::RecoveryKey::parse(recovery_key_secret.expose_secret())
                            .map_err(|_| AppError::Unauthorized("Invalid unseal proof".into()))?;
                    vault
                        .unseal_with_recovery_key(&key)
                        .map_err(|_| AppError::Unauthorized("Invalid unseal proof".into()))?;
                }
                UnsealRequest::Configured => {
                    #[cfg(feature = "sync")]
                    worker
                        .local_api
                        .unlock
                        .as_ref()
                        .ok_or(AppError::Sealed)?
                        .unlock(&vault)?;
                    #[cfg(not(feature = "sync"))]
                    return Err(AppError::Unsupported(
                        "Configured unseal needs the sync feature".into(),
                    ));
                }
            }
            Ok::<_, AppError>(())
        })
        .await
        .map_err(|_| AppError::Internal("Unseal worker failed".into()))??;
        let response = issue_session(&state, None).await?;
        resume_background(state.clone(), &response.0.token);
        Ok(response)
    })
    .await
    .map_err(|_| AppError::Internal("Unseal worker failed".into()))?
}

pub(in crate::serve) async fn seal(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AppError> {
    crate::serve::credentials::spawn_session_job(async move {
        let _lifecycle = state.auth_lifecycle.lock().await;
        drain_session(&state).await?;
        let worker = state.clone();
        crate::serve::credentials::spawn_session_worker(move || {
            worker.local_api.mounts.shutdown()?;
            let vault = worker
                .vault
                .blocking_lock()
                .as_ref()
                .cloned()
                .ok_or(AppError::Sealed)?;
            vault.seal()?;
            Ok::<_, AppError>(())
        })
        .await
        .map_err(|_| AppError::Internal("Seal worker failed".into()))??;
        Ok(Json(serde_json::json!({"status":"sealed", "sealed":true})))
    })
    .await
    .map_err(|_| AppError::Internal("Seal worker failed".into()))?
}
