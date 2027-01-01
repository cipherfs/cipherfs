//! Devices, this device's role and pins, and safe removal.

pub use super::types::{
    DeviceEntry, DeviceSettings, DeviceSettingsUpdate, LogPosition, OnlyLocalVersion,
    SafeToRemoveResponse,
};
use super::types::{
    PairingCancelRequest, PairingConfirmRequest, PairingConfirmResponse, PairingStartRequest,
    PairingStartResponse, RevokeDeviceRequest, RevokeDeviceResponse,
};
use crate::serve::{AppState, error::AppError};
use axum::{Json, extract::State};
use cipherfs::core::{Role, Vault};

pub(in crate::serve) fn rfc3339(time_ms: u64) -> Option<String> {
    i64::try_from(time_ms)
        .ok()
        .and_then(crate::timestamp::rfc3339_millis)
}

fn role_name(role: Role) -> String {
    match role {
        Role::Full => "full",
        Role::Partial => "partial",
    }
    .into()
}

fn positions(frontier: Vec<(cipherfs::core::DeviceId, u64)>) -> Vec<LogPosition> {
    frontier
        .into_iter()
        .map(|(device, seq)| LogPosition {
            device: device.to_string(),
            seq,
        })
        .collect()
}

async fn with_vault<T: Send + 'static>(
    state: AppState,
    operation: impl FnOnce(&Vault) -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        operation(vault)
    })
    .await
    .map_err(|_| AppError::Internal("Device worker failed".into()))?
}

/// Every member device with its role and published position.
pub async fn list_devices(
    State(state): State<AppState>,
) -> Result<Json<Vec<DeviceEntry>>, AppError> {
    with_vault(state, |vault| {
        Ok(Json(
            vault
                .list_devices()?
                .into_iter()
                .map(|device| DeviceEntry {
                    device: device.device.to_string(),
                    name: device.name,
                    role: role_name(device.role),
                    is_self: device.is_self,
                    revoked: device.revoked,
                    recovery_pending: device.recovery_pending,
                    accepted_through_seq: device.accepted_through_seq,
                    last_sync: device.last_sync_ms.and_then(rfc3339),
                    catching_up: device.catching_up,
                    index_frontier: positions(device.index_frontier),
                    content_frontier: positions(device.content_frontier),
                })
                .collect(),
        ))
    })
    .await
}

/// Versions only this device holds; removing it is safe when there are none.
pub async fn safe_to_remove(
    State(state): State<AppState>,
) -> Result<Json<SafeToRemoveResponse>, AppError> {
    with_vault(state, |vault| {
        let mut versions = Vec::new();
        for id in vault.only_local_versions()? {
            let info = vault.version_info(&id)?;
            versions.push(OnlyLocalVersion {
                version: id.to_string(),
                path: info.path,
                timestamp: rfc3339(info.time_ms).unwrap_or_default(),
                size: info.size_bytes,
            });
        }
        Ok(Json(SafeToRemoveResponse {
            safe: versions.is_empty(),
            versions,
        }))
    })
    .await
}

fn settings(vault: &Vault) -> Result<DeviceSettings, AppError> {
    let policy = vault.local_content_policy()?;
    Ok(DeviceSettings {
        role: role_name(vault.role()?),
        pinned_directories: policy.pinned_directories,
        read_cache_max_bytes: policy.read_cache_max_bytes,
    })
}

/// This device's role, pinned directories and read-cache budget.
pub async fn get_device_settings(
    State(state): State<AppState>,
) -> Result<Json<DeviceSettings>, AppError> {
    with_vault(state, |vault| Ok(Json(settings(vault)?))).await
}

/// Change this device's role (published) and local content choices.
pub async fn update_device_settings(
    State(state): State<AppState>,
    Json(update): Json<DeviceSettingsUpdate>,
) -> Result<Json<DeviceSettings>, AppError> {
    let role = match update.role.as_deref() {
        None => None,
        Some("full") => Some(Role::Full),
        Some("partial") => Some(Role::Partial),
        Some(_) => return Err(AppError::BadRequest("Role must be full or partial".into())),
    };
    with_vault(state, move |vault| {
        let mut policy = vault.local_content_policy()?;
        if let Some(directories) = update.pinned_directories {
            policy.pinned_directories.clear();
            for directory in directories {
                policy
                    .pin(&directory)
                    .map_err(|_| AppError::BadRequest("Invalid pinned directory".into()))?;
            }
        }
        if let Some(bytes) = update.read_cache_max_bytes {
            policy.read_cache_max_bytes = bytes;
        }
        vault.set_local_content_policy(&policy)?;
        if let Some(role) = role {
            vault.set_role(role)?;
        }
        Ok(Json(settings(vault)?))
    })
    .await
}

/// Revoke a device and remind the user to rotate opaque-store credentials.
pub async fn revoke_device(
    State(state): State<AppState>,
    Json(request): Json<RevokeDeviceRequest>,
) -> Result<Json<RevokeDeviceResponse>, AppError> {
    let device = cipherfs::core::normalize_id_input(&request.device)
        .parse::<cipherfs::core::DeviceId>()
        .map_err(|_| AppError::BadRequest("Invalid device identity".into()))?;
    with_vault(state, move |vault| {
        Ok(Json(RevokeDeviceResponse {
            epoch: vault.revoke_device(device)?.to_string(),
            notice: "rotate store credentials — rotate credentials for every configured store"
                .into(),
        }))
    })
    .await
}

#[cfg(feature = "iroh-p2p")]
pub(in crate::serve) struct WebPairing {
    session: String,
    created: std::time::Instant,
    acceptance: cipherfs::sync::pairing::PairingAcceptance,
}

/// Connect using a one-time ticket and return SAS without publishing a Member.
#[cfg(feature = "iroh-p2p")]
pub async fn pairing_start(
    State(state): State<AppState>,
    Json(request): Json<PairingStartRequest>,
) -> Result<Json<PairingStartResponse>, AppError> {
    let ticket = cipherfs::sync::pairing::PairTicket::parse(request.ticket_secret.expose_secret())
        .map_err(|_| AppError::BadRequest("Invalid pairing ticket".into()))?;
    let session = state
        .auth_session
        .lock()
        .await
        .clone()
        .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
    let vault = with_vault(state.clone(), |vault| {
        Ok(std::sync::Arc::new(vault.clone()))
    })
    .await?;
    let relay = if request.direct {
        cipherfs::sync::iroh_p2p::RelayConfig::no_relay()
    } else {
        cipherfs::sync::iroh_p2p::RelayConfig::default()
    };
    let credentials = crate::serve::credentials::credentials_for_session(&state, &session)?;
    let acceptance = cipherfs::sync::pairing::PairingAcceptance::connect(
        vault,
        ticket,
        relay,
        credentials.artifact_options.logical_limits(),
    )
    .await
    .map_err(|_| AppError::BadRequest("Pairing ticket proof or connection failed".into()))?;
    if state.auth_session.lock().await.as_ref() != Some(&session) {
        return Err(AppError::Unauthorized("Pairing session changed".into()));
    }
    let sas = acceptance.sas().to_owned();
    let pairing_id = uuid::Uuid::new_v4().to_string();
    let pending = state.sync_state.lock().await.pairing_acceptances.clone();
    let mut entries = pending.lock().await;
    entries.retain(|_, pair| pair.created.elapsed().as_secs() < 60 && pair.session == session);
    if entries.len() >= 8 {
        return Err(AppError::BadRequest("Too many pending pairings".into()));
    }
    entries.insert(
        pairing_id.clone(),
        WebPairing {
            session,
            created: std::time::Instant::now(),
            acceptance,
        },
    );
    drop(entries);
    let expires = pairing_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        pending.lock().await.remove(&expires);
    });
    Ok(Json(PairingStartResponse {
        pairing_id,
        sas: agent_first_data::secret::SecretString::new(sas),
    }))
}

/// Explicit existing-device SAS confirmation. Each pending request is consumed once.
#[cfg(feature = "iroh-p2p")]
pub async fn pairing_confirm(
    State(state): State<AppState>,
    Json(request): Json<PairingConfirmRequest>,
) -> Result<Json<PairingConfirmResponse>, AppError> {
    let session = state
        .auth_session
        .lock()
        .await
        .clone()
        .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
    let pending = state.sync_state.lock().await.pairing_acceptances.clone();
    let pair = pending
        .lock()
        .await
        .remove(&request.pairing_id)
        .ok_or_else(|| AppError::BadRequest("Pairing is expired or already used".into()))?;
    if pair.session != session || pair.created.elapsed().as_secs() >= 60 {
        return Err(AppError::Unauthorized("Pairing session expired".into()));
    }
    let device = pair
        .acceptance
        .confirm(request.confirmed_sas.expose_secret())
        .await
        .map_err(|error| {
            tracing::warn!(error = %error, "Pairing confirmation failed");
            AppError::BadRequest(format!("SAS confirmation failed: {error}"))
        })?;
    Ok(Json(PairingConfirmResponse {
        device: device.to_string(),
    }))
}

#[cfg(not(feature = "iroh-p2p"))]
pub async fn pairing_start(
    State(_state): State<AppState>,
    Json(_request): Json<PairingStartRequest>,
) -> Result<Json<PairingStartResponse>, AppError> {
    Err(AppError::BadRequest(
        "Pairing is unavailable on this server".into(),
    ))
}
#[cfg(not(feature = "iroh-p2p"))]
pub async fn pairing_confirm(
    State(_state): State<AppState>,
    Json(_request): Json<PairingConfirmRequest>,
) -> Result<Json<PairingConfirmResponse>, AppError> {
    Err(AppError::BadRequest(
        "Pairing is unavailable on this server".into(),
    ))
}

/// Release a pending pairing explicitly, without authorizing a Member.
#[cfg(feature = "iroh-p2p")]
pub async fn pairing_cancel(
    State(state): State<AppState>,
    Json(request): Json<PairingCancelRequest>,
) -> Result<Json<bool>, AppError> {
    let session = state
        .auth_session
        .lock()
        .await
        .clone()
        .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
    let pending = state.sync_state.lock().await.pairing_acceptances.clone();
    let mut entries = pending.lock().await;
    if entries
        .get(&request.pairing_id)
        .is_some_and(|pair| pair.session != session)
    {
        return Err(AppError::Unauthorized("Pairing session changed".into()));
    }
    let removed = entries.remove(&request.pairing_id);
    drop(entries);
    let Some(pair) = removed else {
        return Ok(Json(false));
    };
    pair.acceptance
        .cancel()
        .await
        .map_err(|_| AppError::BadRequest("Pairing cancellation failed".into()))?;
    Ok(Json(true))
}

#[cfg(not(feature = "iroh-p2p"))]
pub async fn pairing_cancel(
    State(_state): State<AppState>,
    Json(_request): Json<PairingCancelRequest>,
) -> Result<Json<bool>, AppError> {
    Err(AppError::BadRequest(
        "Pairing is unavailable on this server".into(),
    ))
}

#[cfg(test)]
mod timestamp_contract_tests {
    #[test]
    fn timestamp_output_contract() {
        for (value, expected) in [
            (0, "1970-01-01T00:00:00+00:00"),
            (1, "1970-01-01T00:00:00.001+00:00"),
            (253_402_300_799_999, "9999-12-31T23:59:59.999+00:00"),
            (253_402_300_800_000, "+10000-01-01T00:00:00+00:00"),
        ] {
            assert_eq!(super::rfc3339(value).as_deref(), Some(expected));
        }
        assert_eq!(super::rfc3339(i64::MAX as u64), None);
        assert_eq!(super::rfc3339(u64::MAX), None);
    }
}
