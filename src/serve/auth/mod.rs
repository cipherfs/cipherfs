//! Password authentication and revocable bearer sessions.

pub mod jwt;
pub(in crate::serve) mod sealing;
pub mod uploads;

use crate::serve::{AppState, error::AppError};
use agent_first_data::secret::SecretString;
use axum::{
    Json,
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use cipherfs::core::Vault;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Password submitted only to the local authentication endpoint.
#[derive(Deserialize)]
pub struct LoginRequest {
    #[serde(rename = "password_secret")]
    pub password: SecretString,
}

/// A session credential returned after password authentication.
#[derive(Serialize)]
pub struct LoginResponse {
    #[serde(rename = "token_secret")]
    #[serde(serialize_with = "agent_first_data::secret::serialize_exposed")]
    pub token: SecretString,
    #[serde(rename = "expires_at_rfc3339")]
    pub expires_at: String,
    /// Present once, when this request created the vault.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "recovery_key_secret")]
    #[serde(serialize_with = "agent_first_data::secret::serialize_exposed")]
    pub recovery_key: Option<SecretString>,
}

/// Recovery-key password reset for a vault whose local password was forgotten.
#[derive(Deserialize)]
pub struct ResetPasswordRequest {
    #[serde(rename = "recovery_key_secret")]
    pub recovery_key: SecretString,
    #[serde(rename = "new_password_secret")]
    pub new_password: SecretString,
}

async fn authenticate(
    state: AppState,
    password: SecretString,
    create_if_missing: bool,
) -> Result<Json<LoginResponse>, AppError> {
    let current = cipherfs::core::audit::AuditContext::current();
    let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
        cipherfs::core::audit::AuditContext::unknown(cipherfs::core::audit::AuditEntryPoint::Http)
    } else {
        current
    };
    crate::serve::credentials::audit_context(
        context,
        authenticate_inner(state, password, create_if_missing),
    )
    .await
}

async fn authenticate_inner(
    state: AppState,
    password: SecretString,
    create_if_missing: bool,
) -> Result<Json<LoginResponse>, AppError> {
    if password.is_empty() {
        record_denial(
            &state,
            cipherfs::core::audit::AuditOperation::Unlock,
            cipherfs::core::audit::AuditContext::current(),
            false,
        )
        .await?;
        return Err(AppError::Unauthorized("Invalid password".into()));
    }
    // This transition survives an abandoned HTTP waiter; old accepted work is drained.
    crate::serve::credentials::spawn_session_job(async move {
        let _lifecycle = state.auth_lifecycle.lock().await;
        if state.local_api.is_closing() {
            return Err(AppError::Unauthorized("Vault owner is closing".into()));
        }
        let worker = state.clone();
        let recovery_key = crate::serve::credentials::spawn_session_worker(move || {
            let mut slot = worker.vault.blocking_lock();
            let mut recovery_key = None;
            if let Some(vault) = slot.as_ref() {
                vault
                    .unseal_with_password(password.expose_secret())
                    .map_err(|error| match error {
                        cipherfs::core::Error::AuditUnavailable(failure) => {
                            AppError::AuditUnavailable(failure)
                        }
                        _ => AppError::Unauthorized("Invalid password".into()),
                    })?;
            } else {
                let empty_directory = std::fs::read_dir(&worker.vault_path)
                    .map(|mut entries| entries.next().is_none())
                    .unwrap_or(false);
                let vault =
                    if create_if_missing && (!worker.vault_path.exists() || empty_directory) {
                        Vault::create_with_recovery_key(
                            &worker.vault_path,
                            password.expose_secret(),
                        )
                        .and_then(|(vault, key)| {
                            // The response is the last point this process sees the secret.
                            vault.confirm_recovery_key_delivered(&key)?;
                            recovery_key = Some(key.to_text());
                            Ok(vault)
                        })
                    } else {
                        Vault::open(&worker.vault_path, password.expose_secret())
                    }
                    .map_err(|error| match error {
                        cipherfs::core::Error::AuditUnavailable(failure) => {
                            AppError::AuditUnavailable(failure)
                        }
                        _ => AppError::Unauthorized("Unable to authenticate vault".into()),
                    })?;
                *slot = Some(vault);
            }
            let local_api = worker.local_api.upgrade()?;
            let mut local = local_api.blocking_lock();
            if local.is_none() {
                let vault = slot
                    .as_ref()
                    .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
                *local = Some(crate::serve::local_api::start(&worker, vault)?);
            }
            Ok::<_, AppError>(recovery_key)
        })
        .await
        .map_err(|_| AppError::Internal("Authentication worker failed".into()))?;
        let recovery_key = match recovery_key {
            Ok(key) => key,
            Err(error) => {
                if matches!(&error, AppError::Unauthorized(_)) {
                    // This owned job survives a cancelled HTTP waiter. Sealed Core
                    // password failures already contributed one denial summary.
                    record_denial(
                        &state,
                        cipherfs::core::audit::AuditOperation::Unlock,
                        cipherfs::core::audit::AuditContext::current(),
                        true,
                    )
                    .await?;
                }
                return Err(error);
            }
        };
        issue_session(&state, recovery_key).await
    })
    .await
    .map_err(|_| AppError::Internal("Authentication worker failed".into()))?
}

/// Rotate only the session and credential scope; the owner lease/listener stays live.
/// Caller holds auth_lifecycle and has already verified password/recovery authority.
pub(in crate::serve) async fn issue_session(
    state: &AppState,
    recovery_key: Option<SecretString>,
) -> Result<Json<LoginResponse>, AppError> {
    // Prepare the JWT before revoking anything. Wrong password never reaches here.
    let expires = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_hours(24))
        .map_err(|_| AppError::Internal("Invalid session expiration".into()))?;
    let session_id = uuid::Uuid::new_v4().to_string();
    let token = SecretString::new(jwt::encode(
        &jwt::JWTClaims {
            sub: session_id.clone(),
            exp: expires.as_second() as usize,
        },
        state.jwt_secret.expose_secret(),
    )?);
    drain_session(state).await?;
    // Publish under the same admission gate. No old-context lookup can see the
    // new session before its fresh context exists. A failed rotation stays closed.
    let mut current = state.auth_session.lock().await;
    #[cfg(feature = "sync")]
    state
        .local_api
        .credentials
        .install_fresh(session_id.clone())?;
    *current = Some(session_id);
    Ok(Json(LoginResponse {
        token,
        expires_at: crate::timestamp::rfc3339_instant(expires),
        recovery_key,
    }))
}

/// Revoke admission and drain all accepted session work before key transitions.
pub(in crate::serve) async fn drain_session(state: &AppState) -> Result<(), AppError> {
    {
        let mut current = state.auth_session.lock().await;
        *current = None;
        state.uploads.cancel_all();
    }
    #[cfg(feature = "sync")]
    state.local_api.credentials.revoke();
    #[cfg(feature = "sync")]
    let old_background = {
        let mut activity = state.sync_state.lock().await;
        activity.peer_vault = None;
        activity.credential_session_id = None;
        let background = activity.background.take();
        #[cfg(feature = "iroh-p2p")]
        {
            let pending = activity.pairing_acceptances.clone();
            drop(activity);
            let old = std::mem::take(&mut *pending.lock().await);
            // Provider/transport destruction occurs outside activity/map locks.
            drop(old);
        };
        background
    };
    #[cfg(feature = "sync")]
    if let Some(background) = old_background {
        background.cancel_pending();
        background
            .shutdown()
            .await
            .map_err(|_| AppError::Internal("Synchronization shutdown failed".into()))?;
    }
    state.uploads.wait_idle().await;
    Ok(())
}

fn recovery_reset_error(error: cipherfs::core::Error) -> AppError {
    match error {
        cipherfs::core::Error::InvalidPassword => {
            AppError::Unauthorized("Invalid recovery key".into())
        }
        cipherfs::core::Error::InvalidConfig(_) => {
            AppError::BadRequest("This vault has no recovery key".into())
        }
        _ => AppError::Unauthorized("Unable to reset the vault password".into()),
    }
}

/// Replace this server's forgotten vault password with the recovery key and
/// start a session. Files are not re-encrypted; other clients are unaffected.
pub(in crate::serve) async fn reset_password(
    State(state): State<AppState>,
    local: Option<axum::Extension<crate::serve::local_api::AuthenticatedLocal>>,
    Json(req): Json<ResetPasswordRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    if req.new_password.is_empty() {
        return Err(AppError::BadRequest(
            "Provide a nonempty new password".into(),
        ));
    }
    let recovery_key = cipherfs::core::RecoveryKey::parse(req.recovery_key.expose_secret())
        .map_err(|_| AppError::Unauthorized("Invalid recovery key".into()))?;
    crate::serve::credentials::spawn_session_job(async move {
        let _lifecycle = state.auth_lifecycle.lock().await;
        if state.local_api.is_closing() {
            return Err(AppError::Unauthorized("Vault owner is closing".into()));
        }
        let worker = state.clone();
        crate::serve::credentials::spawn_session_worker(move || {
            let mut slot = worker.vault.blocking_lock();
            if let Some(vault) = slot.as_ref() {
                if local.is_none() {
                    return Err(AppError::Conflict(
                        "Lock the vault before resetting its password".into(),
                    ));
                }
                vault
                    .reset_password_for_open_vault(&recovery_key, req.new_password.expose_secret())
                    .map_err(recovery_reset_error)?;
            } else {
                *slot = Some(
                    Vault::reset_password_with_recovery_key(
                        &worker.vault_path,
                        &recovery_key,
                        req.new_password.expose_secret(),
                    )
                    .map_err(recovery_reset_error)?,
                );
                let vault = slot
                    .as_ref()
                    .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
                *worker.local_api.upgrade()?.blocking_lock() =
                    Some(crate::serve::local_api::start(&worker, vault)?);
            }
            Ok::<_, AppError>(())
        })
        .await
        .map_err(|_| AppError::Internal("Password reset worker failed".into()))??;
        let response = issue_session(&state, None).await?;
        resume_background(state.clone(), &response.0.token);
        Ok(response)
    })
    .await
    .map_err(|_| AppError::Internal("Password reset worker failed".into()))?
}

/// Create a recovery key for a vault that has none, and show it once.
pub async fn set_up_recovery_key(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        let key = vault.set_up_recovery_key().map_err(|error| match error {
            cipherfs::core::Error::AlreadyExists(_) => {
                AppError::Conflict("This vault already has a recovery key".into())
            }
            other => AppError::from(other),
        })?;
        // The response is the last point this process sees the secret.
        vault.confirm_recovery_key_delivered(&key)?;
        Ok(Json(
            json!({ "recovery_key_secret": key.to_text().expose_secret() }),
        ))
    })
    .await
    .map_err(|_| AppError::Internal("Recovery key worker failed".into()))?
}

/// Open an existing vault after authenticating its password.
pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    let response = authenticate(state.clone(), req.password, false).await?;
    resume_background(state, &response.0.token);
    Ok(response)
}

/// Open a vault, or initialize the configured path when it does not yet exist.
pub async fn unlock(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    let response = authenticate(state.clone(), req.password, true).await?;
    resume_background(state, &response.0.token);
    Ok(response)
}

/// Queue saved stores and peers with the session that authenticated this request.
pub(in crate::serve) fn resume_background(state: AppState, _token: &SecretString) {
    #[cfg(feature = "sync")]
    {
        let session = jwt::decode(_token.expose_secret(), state.jwt_secret.expose_secret())
            .ok()
            .map(|claims| claims.sub);
        drop(tokio::spawn(
            crate::serve::api::sync::resume_background_for_session(state, session),
        ));
    }
    #[cfg(not(feature = "sync"))]
    drop(state);
}

/// Require a valid unexpired token issued for the currently active session.
pub async fn require_session(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let operation = crate::serve::transport_audit::operation(&request).0;
    let context = cipherfs::core::audit::AuditContext::unknown(
        if request
            .extensions()
            .get::<crate::serve::local_api::AuthenticatedLocal>()
            .is_some()
        {
            cipherfs::core::audit::AuditEntryPoint::LocalApi
        } else {
            cipherfs::core::audit::AuditEntryPoint::Http
        },
    );
    let result = require_session_inner(State(state.clone()), request, next).await;
    if matches!(
        &result,
        Err(AppError::Unauthorized(_) | AppError::Forbidden(_))
    ) {
        record_denial(&state, operation, context, false).await?;
    }
    result
}

async fn record_denial(
    state: &AppState,
    operation: cipherfs::core::audit::AuditOperation,
    context: cipherfs::core::audit::AuditContext,
    sealed_already_counted: bool,
) -> Result<(), AppError> {
    // Never wait for the vault slot to reject unauthenticated input. The cached
    // capability is weak and can only record a denial, even while logout waits.
    if let Ok(vault) = state.vault.try_lock() {
        if let Some(vault) = vault.as_ref() {
            state.local_api.observe_audit_owner(vault);
        }
    }
    if let Some(observer) = state.local_api.audit_observer() {
        crate::serve::credentials::spawn_session_worker(move || {
            context.run(|| observer.record_denial(operation, sealed_already_counted))
        })
        .await
        .map_err(|_| AppError::Internal("Audit denial worker failed".into()))??;
    }
    Ok(())
}

async fn require_session_inner(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    if request
        .extensions()
        .get::<crate::serve::local_api::AuthenticatedLocal>()
        .is_some()
    {
        crate::serve::local_api::admit_local(&state, &mut request).await?;
        let session = request
            .extensions()
            .get::<uploads::SessionId>()
            .cloned()
            .ok_or_else(|| AppError::Unauthorized("Authentication required".into()))?;
        return crate::serve::credentials::admitted(&state, session, request, next).await;
    }
    let token = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Unauthorized("Authentication required".into()))?;
    let claims = jwt::decode(token, state.jwt_secret.expose_secret())?;
    if state.auth_session.lock().await.as_deref() != Some(claims.sub.as_str()) {
        return Err(AppError::Unauthorized("Session expired or revoked".into()));
    }
    crate::serve::credentials::admitted(&state, uploads::SessionId(claims.sub), request, next).await
}

struct SessionRevocation {
    close_result: Result<(), AppError>,
    local: Option<crate::serve::local_api::LocalApiServer>,
    issuer: Option<u64>,
    #[cfg(feature = "sync")]
    peer: Option<std::sync::Arc<cipherfs::sync::BackgroundSync>>,
}

impl SessionRevocation {
    /// Called by a blocking worker holding the outer vault slot.
    fn close_locked(_state: &AppState, slot: &mut Option<Vault>, issuer: Option<u64>) -> Self {
        if let Some(vault) = slot.as_ref() {
            // Remove discovery before dropping the private listener and its credential.
            let _ = vault.clear_local_endpoint();
        }
        let local = _state
            .local_api
            .upgrade()
            .ok()
            .and_then(|slot| slot.blocking_lock().take());
        if let Some(local) = &local {
            local.stop(issuer);
        }
        #[cfg(feature = "sync")]
        let peer = {
            let mut activity = _state.sync_state.blocking_lock();
            #[cfg(feature = "iroh-p2p")]
            activity.pairing_acceptances.blocking_lock().clear();
            activity.peer_vault = None;
            activity.background.take()
        };
        let mount_result = _state.local_api.mounts.shutdown();
        let close_result = slot
            .take()
            .map_or(Ok(()), |vault| vault.close().map_err(AppError::from))
            .and(mount_result);
        Self {
            close_result,
            local,
            issuer,
            #[cfg(feature = "sync")]
            peer,
        }
    }

    async fn finish(self) -> Result<(), AppError> {
        if let Some(local) = self.local {
            local.shutdown(self.issuer).await;
        }
        // A failed database close must still stop the retained endpoint. No
        // application vault mutex is held while waiting for network shutdown.
        #[cfg(feature = "sync")]
        let shutdown_result = match self.peer {
            Some(peer) => peer
                .shutdown()
                .await
                .map_err(|_| AppError::Internal("Synchronization shutdown failed".into())),
            None => Ok(()),
        };
        #[cfg(not(feature = "sync"))]
        let shutdown_result = Ok(());
        self.close_result.and(shutdown_result)
    }
}

/// Close the vault and revoke the session, including all copies of its token.
pub async fn logout(State(state): State<AppState>) -> Result<Json<serde_json::Value>, AppError> {
    let issuer = crate::serve::local_api::request_connection_id();
    // Session revocation and endpoint shutdown outlive a disconnected HTTP waiter.
    crate::serve::credentials::spawn_session_job(async move {
        // Revoke immediately even when an admitted setup or login still owns the
        // lifecycle lock. Its owned job must drain before the database can close.
        {
            let mut session = state.auth_session.lock().await;
            *session = None;
            state.uploads.cancel_all();
        }
        #[cfg(feature = "sync")]
        state.local_api.credentials.revoke();
        let _lifecycle = state.auth_lifecycle.lock().await;
        // Revoke any session issued by an earlier admitted login, then cancel
        // and join its background work before closing that work's audit owner.
        // Close the vault even when transport shutdown reports an error.
        let drained = drain_session(&state).await;
        state.uploads.wait_idle().await;
        let worker = state.clone();
        let revocation = crate::serve::credentials::spawn_session_worker(move || {
            let mut slot = worker.vault.blocking_lock();
            SessionRevocation::close_locked(&worker, &mut slot, issuer)
        })
        .await
        .map_err(|_| AppError::Internal("Logout worker failed".into()))?;
        let closed = revocation.finish().await;
        drained?;
        closed?;
        Ok(Json(json!({"status": "logged_out"})))
    })
    .await
    .map_err(|_| AppError::Internal("Logout worker failed".into()))?
}

/// Password rewrapping request. Passwords deliberately have no Debug implementation.
#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    #[serde(rename = "old_password_secret")]
    pub old_password: SecretString,
    #[serde(rename = "new_password_secret")]
    pub new_password: SecretString,
}

/// Rewrap the vault key and revoke existing sessions after the commit succeeds.
pub async fn change_password(
    State(state): State<AppState>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if req.old_password.is_empty()
        || req.new_password.is_empty()
        || req.old_password.ct_eq(&req.new_password)
    {
        return Err(AppError::BadRequest(
            "Provide different nonempty old and new passwords".into(),
        ));
    }
    let issuer = crate::serve::local_api::request_connection_id();
    crate::serve::credentials::spawn_session_job(async move {
        let admitted_session = crate::serve::credentials::request_session();
        let _lifecycle = state.auth_lifecycle.lock().await;
        if let Some(admitted) = admitted_session {
            if state.auth_session.lock().await.as_deref() != Some(admitted.0.as_str()) {
                return Err(AppError::Unauthorized("Session expired or revoked".into()));
            }
        }
        let worker = state.clone();
        crate::serve::credentials::spawn_session_worker(move || {
            let mut slot = worker.vault.blocking_lock();
            let vault = slot
                .as_mut()
                .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
            vault
                .change_password(
                    req.old_password.expose_secret(),
                    req.new_password.expose_secret(),
                )
                .map_err(|error| match error {
                    cipherfs::core::Error::InvalidPassword => {
                        AppError::Unauthorized("Invalid old password".into())
                    }
                    other => AppError::from(other),
                })?;
            let mut session = worker.auth_session.blocking_lock();
            *session = None;
            worker.uploads.cancel_all();
            Ok::<_, AppError>(())
        })
        .await
        .map_err(|_| AppError::Internal("Password worker failed".into()))??;
        #[cfg(feature = "sync")]
        state.local_api.credentials.revoke();
        state.uploads.wait_idle().await;
        let worker = state.clone();
        let revocation = crate::serve::credentials::spawn_session_worker(move || {
            let mut slot = worker.vault.blocking_lock();
            SessionRevocation::close_locked(&worker, &mut slot, issuer)
        })
        .await
        .map_err(|_| AppError::Internal("Password worker failed".into()))?;
        revocation.finish().await?;
        Ok(Json(json!({"status": "password_changed"})))
    })
    .await
    .map_err(|_| AppError::Internal("Password worker failed".into()))?
}
