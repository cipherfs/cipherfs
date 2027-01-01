//! Platform mount implementations are supplied by the owner executable.

use crate::serve::{AppError, AppState, local_api::AuthenticatedLocal};
use axum::{Extension, Json, extract::State};
use cipherfs::core::Vault;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MountRequest {
    pub mount_point_path: PathBuf,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub unmount: bool,
    #[serde(default = "default_backend")]
    pub backend: String,
}
fn default_backend() -> String {
    "auto".into()
}

/// All callbacks run on a blocking worker. Shutdown must stop and join every
/// owned mount before returning, so Core can close without retained readers.
pub trait OwnerMountService: Send + Sync {
    fn request(
        &self,
        vault: Vault,
        vault_path: PathBuf,
        request: MountRequest,
    ) -> Result<(), AppError>;
    fn shutdown(&self) -> Result<(), AppError>;
}

/// Listener copies retain only a weak reference to prevent owner cycles.
#[derive(Clone, Default)]
pub(in crate::serve) struct MountSlot {
    owned: Option<Arc<dyn OwnerMountService>>,
    weak: Option<std::sync::Weak<dyn OwnerMountService>>,
}
impl MountSlot {
    pub fn new(service: Arc<dyn OwnerMountService>) -> Self {
        Self {
            weak: Some(Arc::downgrade(&service)),
            owned: Some(service),
        }
    }
    pub fn downgrade(&self) -> Self {
        Self {
            owned: None,
            weak: self.weak.clone(),
        }
    }
    pub fn get(&self) -> Option<Arc<dyn OwnerMountService>> {
        self.owned
            .clone()
            .or_else(|| self.weak.as_ref().and_then(std::sync::Weak::upgrade))
    }
    pub fn shutdown(&self) -> Result<(), AppError> {
        self.get().map_or(Ok(()), |service| service.shutdown())
    }
}

pub(in crate::serve) async fn mount(
    State(state): State<AppState>,
    local: Option<Extension<AuthenticatedLocal>>,
    Json(request): Json<MountRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if local.is_none() {
        return Err(AppError::Forbidden(
            "Mounting requires the private local transport".into(),
        ));
    }
    let service = state.local_api.mounts.get().ok_or_else(|| {
        AppError::Unsupported("Mount service is unavailable in this owner".into())
    })?;
    #[cfg(feature = "sync")]
    crate::serve::api::sync::resume_background(state.clone()).await;
    crate::serve::credentials::spawn_session_job(async move {
        // Retain lifecycle serialization even if the HTTP waiter disconnects,
        // but never hold the vault slot across native mount tools. Diagnostics
        // and ordinary readers must remain usable while a checker is stalled.
        let _lifecycle = crate::serve::credentials::session_lifecycle(&state).await?;
        if let Some(session) = crate::serve::credentials::request_session() {
            if state.auth_session.lock().await.as_deref() != Some(session.0.as_str()) {
                return Err(AppError::Unauthorized("Session expired or revoked".into()));
            }
        }
        let worker = state.clone();
        crate::serve::credentials::spawn_session_worker(move || {
            let vault = worker
                .vault
                .blocking_lock()
                .as_ref()
                .cloned()
                .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
            service.request(vault, worker.vault_path.clone(), request)?;
            Ok(Json(serde_json::json!({"status":"ok"})))
        })
        .await
        .map_err(|_| AppError::Internal("Mount worker failed".into()))?
    })
    .await
    .map_err(|_| AppError::Internal("Mount worker failed".into()))?
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    struct WaitingMount {
        entered: tokio::sync::Notify,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        requested: std::sync::atomic::AtomicBool,
        stopped: std::sync::atomic::AtomicBool,
    }
    impl OwnerMountService for WaitingMount {
        fn request(&self, _: Vault, _: PathBuf, _: MountRequest) -> Result<(), AppError> {
            self.requested
                .store(true, std::sync::atomic::Ordering::Release);
            self.entered.notify_one();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            Ok(())
        }
        fn shutdown(&self) -> Result<(), AppError> {
            self.stopped
                .store(true, std::sync::atomic::Ordering::Release);
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waiting_mount_keeps_vault_slot_available_and_logout_waits_for_cleanup() {
        use std::time::Duration;
        let root = tempfile::tempdir().unwrap();
        Vault::create(root.path(), "password")
            .unwrap()
            .close()
            .unwrap();
        let (release, receive) = std::sync::mpsc::channel();
        let service = Arc::new(WaitingMount {
            entered: Default::default(),
            release: std::sync::Mutex::new(receive),
            requested: Default::default(),
            stopped: Default::default(),
        });
        let mut state = AppState::new(root.path().to_path_buf());
        state.local_api.set_mount_service(service.clone());
        let _ = crate::serve::auth::login(
            State(state.clone()),
            Json(crate::serve::auth::LoginRequest {
                password: agent_first_data::secret::SecretString::new("password"),
            }),
        )
        .await
        .unwrap();
        let worker = state.clone();
        let pending = tokio::spawn(async move {
            mount(
                State(worker),
                Some(Extension(AuthenticatedLocal)),
                Json(MountRequest {
                    mount_point_path: PathBuf::from("/mounted"),
                    read_only: false,
                    unmount: false,
                    backend: "auto".into(),
                }),
            )
            .await
        });
        service.entered.notified().await;
        let accessible = tokio::time::timeout(Duration::from_millis(200), state.vault.lock())
            .await
            .is_ok();
        let logout = tokio::spawn(crate::serve::auth::logout(State(state.clone())));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let logout_waited = !logout.is_finished();
        release.send(()).unwrap();
        let _ = pending.await.unwrap().unwrap();
        let _ = logout.await.unwrap().unwrap();
        assert!(
            accessible,
            "Native mount setup must not monopolize the vault slot"
        );
        assert!(
            logout_waited,
            "Logout must drain accepted mount setup before closing Core"
        );
        assert!(service.stopped.load(std::sync::atomic::Ordering::Acquire));
        assert!(state.vault.lock().await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revoked_mount_waiter_releases_its_admission_before_lifecycle_unlocks() {
        use std::time::Duration;
        let root = tempfile::tempdir().unwrap();
        Vault::create(root.path(), "password")
            .unwrap()
            .close()
            .unwrap();
        let (release, receive) = std::sync::mpsc::channel();
        release.send(()).unwrap();
        let service = Arc::new(WaitingMount {
            entered: Default::default(),
            release: std::sync::Mutex::new(receive),
            requested: Default::default(),
            stopped: Default::default(),
        });
        let mut state = AppState::new(root.path().to_path_buf());
        state.local_api.set_mount_service(service.clone());
        let _ = crate::serve::auth::login(
            State(state.clone()),
            Json(crate::serve::auth::LoginRequest {
                password: agent_first_data::secret::SecretString::new("password"),
            }),
        )
        .await
        .unwrap();
        let lifecycle = state.auth_lifecycle.lock().await;
        let entered = Arc::new(tokio::sync::Notify::new());
        let ready = entered.clone();
        let worker = state.clone();
        let pending = tokio::spawn(async move {
            crate::serve::credentials::native_session(&worker, async {
                ready.notify_one();
                mount(
                    State(worker.clone()),
                    Some(Extension(AuthenticatedLocal)),
                    Json(MountRequest {
                        mount_point_path: PathBuf::from("/mounted"),
                        read_only: false,
                        unmount: false,
                        backend: "auto".into(),
                    }),
                )
                .await
            })
            .await
        });
        entered.notified().await;
        *state.auth_session.lock().await = None;
        state.uploads.cancel_all();
        assert!(pending.await.unwrap().is_err());
        let drained = tokio::time::timeout(Duration::from_secs(1), state.uploads.wait_idle())
            .await
            .is_ok();
        drop(lifecycle);
        let _ = crate::serve::auth::logout(State(state)).await.unwrap();
        assert!(
            drained,
            "Revoked setup must not retain a permit behind logout's lifecycle lock"
        );
        assert!(!service.requested.load(std::sync::atomic::Ordering::Acquire));
    }
}
