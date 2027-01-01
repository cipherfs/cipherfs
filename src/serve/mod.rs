//! # CipherFS Web Library
//!
//! This library provides the Web API and server components for CipherFS.

pub mod api;
pub mod auth;
mod credentials;
pub mod daemon;
pub mod error;
pub mod local_api;
pub mod owner_mount;
#[cfg(feature = "s3-gateway")]
pub mod s3_gateway;
pub mod server;

// Re-export the server module items
pub use error::AppError;
pub use server::{AppState, create_router};

/// Authenticate an owner without exposing the HTTP framework to an embedder.
pub async fn login_owner(
    state: &AppState,
    password: agent_first_data::secret::SecretString,
) -> Result<(), AppError> {
    let _ = auth::login(
        axum::extract::State(state.clone()),
        axum::Json(auth::LoginRequest { password }),
    )
    .await?;
    Ok(())
}

/// Revoke and drain the owner's mounts, requests, synchronization and endpoint.
pub async fn logout_owner(state: &AppState) -> Result<(), AppError> {
    state.local_api.begin_shutdown();
    let _ = auth::logout(axum::extract::State(state.clone())).await?;
    Ok(())
}

/// Keep an unlocked local owner alive without an HTTP port or a mounted filesystem.
pub async fn serve_local_owner(
    vault_path: std::path::PathBuf,
    password_secret: agent_first_data::secret::SecretString,
) -> anyhow::Result<()> {
    serve_local_owner_with_options(vault_path, password_secret, Default::default()).await
}

pub async fn serve_local_owner_with_options(
    vault_path: std::path::PathBuf,
    password_secret: agent_first_data::secret::SecretString,
    options: cipherfs::core::LocalArtifactOptions,
) -> anyhow::Result<()> {
    serve_local_owner_with_mount_service(vault_path, password_secret, options, None, || {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "LOCAL_API_READY")?;
        stdout.flush()
    })
    .await
}

pub async fn serve_local_owner_with_mount_service(
    vault_path: std::path::PathBuf,
    password_secret: agent_first_data::secret::SecretString,
    options: cipherfs::core::LocalArtifactOptions,
    mounts: Option<std::sync::Arc<dyn owner_mount::OwnerMountService>>,
    ready: impl FnOnce() -> std::io::Result<()>,
) -> anyhow::Result<()> {
    let mut state = AppState::new_with_options(vault_path, options);
    if let Some(mounts) = mounts {
        state.local_api.set_mount_service(mounts);
    }
    crate::serve::auth::sealing::start_sealed_owner(&state).await?;
    let _ = crate::serve::auth::login(
        axum::extract::State(state.clone()),
        axum::Json(crate::serve::auth::LoginRequest {
            password: password_secret,
        }),
    )
    .await?;
    ready()?;
    let signal = tokio::select! {
        signal = async { wait_for_shutdown().await; Ok::<_, std::io::Error>(()) } => signal,
        _ = async {
            let mut next_notice_check = tokio::time::Instant::now();
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                if state.vault.lock().await.is_none() { break; }
                if tokio::time::Instant::now() >= next_notice_check {
                    next_notice_check = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                    let worker = state.clone();
                    match crate::serve::credentials::spawn_session_worker(move || {
                        let slot = worker.vault.blocking_lock();
                        slot.as_ref().map_or(Ok(false), cipherfs::core::Vault::maintain_recovery_claims)
                    }).await {
                        Ok(Ok(_)) => {},
                        _ => tracing::warn!(error_code = "recovery_notice_maintenance_failed", "Recovery notice maintenance failed"),
                    }
                }
            }
        } => Ok(()),
    };
    state.local_api.begin_shutdown();
    let close = crate::serve::auth::logout(axum::extract::State(state.clone())).await;
    state.local_api.wait_idle().await;
    signal?;
    let _ = close?;
    Ok(())
}

/// Both console interruption and service-manager termination drain owners.
pub async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(all(test, feature = "sync", feature = "iroh-p2p"))]
#[path = "artifact_options_tests.rs"]
mod artifact_options_tests;

pub use credentials::native_session;

/// Recovery reset for an in-process owner; no transport or second RPC is involved.
pub async fn reset_owner_password(
    state: AppState,
    recovery_key: agent_first_data::secret::SecretString,
    new_password: agent_first_data::secret::SecretString,
) -> Result<(), AppError> {
    let _ = auth::reset_password(
        axum::extract::State(state),
        None,
        axum::Json(auth::ResetPasswordRequest {
            recovery_key,
            new_password,
        }),
    )
    .await?;
    Ok(())
}

/// Seal an in-process owner while keeping its private discovery endpoint alive.
pub async fn seal_owner(state: AppState) -> Result<(), AppError> {
    let _ = auth::sealing::seal(axum::extract::State(state)).await?;
    Ok(())
}

/// Attach a native owner's existing Core lease to the standard private API.
/// The embedder has already authenticated through SyncedVault; no TCP is opened.
#[cfg(all(feature = "sync", feature = "iroh-p2p"))]
pub async fn attach_native_owner(
    state: &AppState,
    synced: &cipherfs::sync::SyncedVault,
) -> Result<(), AppError> {
    let _lifecycle = state.auth_lifecycle.lock().await;
    let core = synced.core().map_err(|_| AppError::Sealed)?;
    let worker = state.clone();
    credentials::spawn_session_worker(move || {
        // The sync worker may hold the Core lock briefly after opening the vault.
        if !core.info().unlocked {
            return Err(AppError::Sealed);
        }
        let mut slot = worker.vault.blocking_lock();
        *slot = Some((*core).clone());
        let local_api = worker.local_api.upgrade()?;
        let mut local = local_api.blocking_lock();
        if local.is_none() {
            *local = Some(local_api::start(
                &worker,
                slot.as_ref().ok_or(AppError::Sealed)?,
            )?)
        }
        Ok::<_, AppError>(())
    })
    .await
    .map_err(|_| AppError::Internal("Owner attachment worker failed".into()))??;
    let reply = auth::issue_session(state, None).await?;
    auth::resume_background(state.clone(), &reply.0.token);
    Ok(())
}

mod transport_audit;
