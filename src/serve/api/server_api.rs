//! Application server controls reuse Core identities, streaming and holder proofs.
use super::files::{self, UploadTarget};
use crate::serve::{
    AppError, AppState,
    auth::uploads::{ActiveUpload, SessionId, cancelled, revoked},
};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, put},
};
use cipherfs::core::{
    DurabilityRequirement, FileId, ServerCachePolicy, Vault, VersionDurability, VersionId,
    WriteReceipt,
};
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;

pub(in crate::serve) fn register_routes(router: Router<AppState>) -> Router<AppState> {
    router
        .route("/server/file", get(read_file_id).put(write))
        .route("/server/durability", get(durability).post(confirm))
        .route("/server/cache", get(cache_policy).put(set_cache_policy))
        .route("/server/pins", put(pin).delete(unpin))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileIdentityQuery {
    pub file_id: FileId,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionQuery {
    pub version: VersionId,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteQuery {
    pub path: Option<String>,
    pub file_id: Option<FileId>,
    pub level: Option<String>,
    pub full_devices_count: Option<u32>,
    pub timeout_ms: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmationRequest {
    pub version: VersionId,
    pub requirement: DurabilityRequirement,
    pub timeout_ms: u64,
}
fn validate_timeout(timeout_ms: u64) -> Result<(), AppError> {
    if !(1..=3_600_000).contains(&timeout_ms) {
        return Err(AppError::BadRequest(
            "Durability timeout must be 1 to 3600000 ms".into(),
        ));
    }
    Ok(())
}
fn requirement(level: Option<&str>, count: Option<u32>) -> Result<DurabilityRequirement, AppError> {
    let value = match (level.unwrap_or("local"), count) {
        ("local", None) => DurabilityRequirement::Local,
        ("store", None) => DurabilityRequirement::Store,
        ("full_devices", Some(count)) => DurabilityRequirement::FullDevices { count },
        _ => {
            return Err(AppError::BadRequest(
                "Choose local, store, or full_devices with a count".into(),
            ));
        }
    };
    value.validate()?;
    Ok(value)
}
async fn worker<T: Send + 'static>(
    state: AppState,
    session: &SessionId,
    action: impl FnOnce(&Vault) -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    let expected = session.0.clone();
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let current = state.auth_session.blocking_lock();
        if current.as_deref() != Some(expected.as_str()) {
            return Err(revoked());
        }
        let vault = slot.as_ref().ok_or_else(revoked)?;
        action(vault)
    })
    .await
    .map_err(|_| AppError::Internal("Server operation worker failed".into()))?
}

async fn confirmation_worker<T: Send + 'static>(
    state: AppState,
    active: &ActiveUpload,
    action: impl FnOnce(&Vault) -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    let expected = active.session.clone();
    let permit = active.worker_permit();
    let signal = active.signal();
    crate::serve::credentials::spawn_session_worker(move || {
        // Keep this admitted worker in the drain registry even if its HTTP
        // waiter times out. Full storage may be writing to slow disks.
        let _permit = permit;
        let vault = {
            let slot = state.vault.blocking_lock();
            let current = state.auth_session.blocking_lock();
            if *signal.borrow() || current.as_deref() != Some(expected.0.as_str()) {
                return Err(revoked());
            }
            slot.as_ref().cloned().ok_or_else(revoked)?
        };
        // The request can finish while this worker is still publishing.
        // Attribute its operations to the caller without reusing that completed attempt.
        cipherfs::core::audit::AuditContext::current().run_independent(|| action(&vault))
    })
    .await
    .map_err(|_| AppError::Internal("Server operation worker failed".into()))?
}

pub async fn read_file_id(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Query(query): Query<FileIdentityQuery>,
    headers: HeaderMap,
) -> Result<Response, files::FileApiError> {
    let info = worker(state.clone(), &session, move |vault| {
        Ok(vault.open_file_id_handle(&query.file_id)?.info()?)
    })
    .await?;
    // The existing head adapter pins that exact version. A racing move may
    // require retrying, but cannot substitute a file reusing the old path.
    files::download_selected(state, info.path, headers, Some(info.version), session).await
}

pub async fn write(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Query(query): Query<WriteQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, AppError> {
    let requirement = requirement(query.level.as_deref(), query.full_devices_count)?;
    let timeout_ms = query.timeout_ms.unwrap_or(30_000);
    validate_timeout(timeout_ms)?;
    let target = match (query.path, query.file_id) {
        (Some(path), None) => UploadTarget::Path(path),
        (None, Some(file)) => UploadTarget::FileId(file),
        _ => {
            return Err(AppError::BadRequest(
                "Provide exactly one path or file_id".into(),
            ));
        }
    };
    let active = ActiveUpload::admit(&state, session).await?;
    let (_, receipt) = files::upload_version_admitted(
        state.clone(),
        target,
        headers,
        body,
        &active,
        requirement != DurabilityRequirement::Local,
    )
    .await?;
    if *active.signal().borrow() {
        return Ok(after_commit_error(revoked().into_response(), Some(receipt)));
    }
    if requirement == DurabilityRequirement::Local {
        return Ok(Json(
            json!({"status":"committed","receipt":receipt,"confirmed_requirement":requirement}),
        )
        .into_response());
    }
    // A successful local commit is independently observable even if its wait
    // later times out or the response cannot be delivered.
    Ok(wait(
        state,
        &active,
        receipt.version,
        requirement,
        timeout_ms,
        Some(receipt),
    )
    .await)
}

pub async fn durability(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Query(query): Query<VersionQuery>,
) -> Result<Json<VersionDurability>, AppError> {
    worker(state, &session, move |vault| {
        Ok(Json(vault.version_durability(&query.version)?))
    })
    .await
}

pub async fn confirm(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Json(request): Json<ConfirmationRequest>,
) -> Result<Response, AppError> {
    request.requirement.validate()?;
    validate_timeout(request.timeout_ms)?;
    let active = ActiveUpload::admit(&state, session).await?;
    Ok(wait(
        state,
        &active,
        request.version,
        request.requirement,
        request.timeout_ms,
        None,
    )
    .await)
}

fn confirmation_error(status: StatusCode, code: &str, details: serde_json::Value) -> Response {
    let mut event = cipherfs::diagnostics::error(
        code,
        "Local commit is not rolled back. Resume confirmation for this version.",
        false,
    )
    .into_value();
    if let (Some(error), Some(details)) = (event["error"].as_object_mut(), details.as_object()) {
        error.extend(details.clone());
    }
    (status, Json(event)).into_response()
}

async fn wait(
    state: AppState,
    active: &ActiveUpload,
    version: VersionId,
    requirement: DurabilityRequirement,
    timeout_ms: u64,
    receipt: Option<WriteReceipt>,
) -> Response {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    let mut signal = active.signal();
    // Existing session setup owns and revalidates the asynchronous resume job.
    let resume_state = state.clone();
    let _resume = crate::serve::credentials::spawn_session_job(async move {
        super::sync::resume_background(resume_state.clone()).await;
        if let Some(background) = &resume_state.sync_state.lock().await.background {
            background.notify_change();
        }
    });
    loop {
        let result = tokio::select! {
            biased;
            _ = cancelled(&mut signal) => Err(revoked()),
            _ = tokio::time::sleep_until(deadline) => return confirmation_error(StatusCode::GATEWAY_TIMEOUT, "DURABILITY_TIMEOUT", json!({"receipt":receipt,"version":version})),
            result = confirmation_worker(state.clone(), active, move |vault| {
                let status = vault.version_durability(&version)?;
                if requirement != DurabilityRequirement::Local && !status.satisfies(requirement) {
                    vault.flush_pending_records()?;
                    vault.flush_remote_pack(true)?;
                    if matches!(requirement, DurabilityRequirement::FullDevices { .. }) {
                        vault.flush_full_recovery_boundary(&version)?;
                    }
                }
                Ok(status)
            }) => result,
        };
        let status = match result {
            Ok(status) => status,
            Err(error) => return after_commit_error(error.into_response(), receipt),
        };
        if status.satisfies(requirement) {
            return Json(json!({"status":"confirmed","receipt":receipt,"confirmation":status,"confirmed_requirement":requirement})).into_response();
        }
        if let Ok(sync) = state.sync_state.try_lock() {
            if let Some(background) = &sync.background {
                background.notify_change();
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return confirmation_error(
                StatusCode::GATEWAY_TIMEOUT,
                "DURABILITY_TIMEOUT",
                json!({"receipt":receipt,"confirmation":status}),
            );
        }
        tokio::select! {
            biased;
            _ = cancelled(&mut signal) => return after_commit_error(revoked().into_response(), receipt),
            _ = tokio::time::sleep_until(deadline.min(now + Duration::from_millis(100))) => {}
        }
    }
}
fn after_commit_error(response: Response, receipt: Option<WriteReceipt>) -> Response {
    match receipt {
        None => response,
        Some(receipt) => confirmation_error(
            response.status(),
            "DURABILITY_CONFIRMATION_FAILED",
            json!({"receipt":receipt}),
        ),
    }
}

pub async fn cache_policy(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
) -> Result<Json<ServerCachePolicy>, AppError> {
    worker(state, &session, |vault| {
        Ok(Json(vault.server_cache_policy()?))
    })
    .await
}
pub async fn set_cache_policy(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Json(policy): Json<ServerCachePolicy>,
) -> Result<Json<ServerCachePolicy>, AppError> {
    worker(state, &session, move |vault| {
        vault.set_server_cache_policy(&policy)?;
        Ok(Json(policy))
    })
    .await
}
pub async fn pin(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Query(query): Query<FileIdentityQuery>,
) -> Result<Json<ServerCachePolicy>, AppError> {
    worker(state, &session, move |vault| {
        vault.pin_file(&query.file_id)?;
        Ok(Json(vault.server_cache_policy()?))
    })
    .await
}
pub async fn unpin(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Query(query): Query<FileIdentityQuery>,
) -> Result<Json<ServerCachePolicy>, AppError> {
    worker(state, &session, move |vault| {
        vault.unpin_file(&query.file_id)?;
        Ok(Json(vault.server_cache_policy()?))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn health_responds_during_tail_confirmation() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let state = AppState::new(root.path().to_path_buf());
        *state.vault.lock().await = Some(vault);
        let session = SessionId("confirmation-session".into());
        *state.auth_session.lock().await = Some(session.0.clone());
        let active = ActiveUpload::admit(&state, session).await?;
        let (entered, arrival) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let confirmation = tokio::spawn({
            let state = state.clone();
            async move {
                confirmation_worker(state, &active, move |_| {
                    entered.send(()).map_err(|_| revoked())?;
                    resume
                        .recv_timeout(Duration::from_secs(10))
                        .map_err(|_| revoked())
                })
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), arrival).await??;
        let health = tokio::time::timeout(
            Duration::from_secs(2),
            super::super::recovery::health(State(state.clone())),
        )
        .await;
        confirmation.abort();
        assert!(confirmation.await.is_err_and(|error| error.is_cancelled()));
        let wait =
            tokio::time::timeout(Duration::from_millis(100), state.uploads.wait_idle()).await;
        release.send(())?;
        tokio::time::timeout(Duration::from_secs(5), state.uploads.wait_idle()).await?;
        let Json(health) = health??;
        assert_eq!(health["status"], "ok");
        assert_eq!(health["staged_bytes"], 0);
        assert!(
            wait.is_err(),
            "Closing the request must retain the worker permit"
        );
        Ok(())
    }
}
