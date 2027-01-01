//! Recovery notices are exposed separately from frozen frontend DTOs.

use crate::serve::{AppState, error::AppError};
use axum::{Json, extract::State};
use cipherfs::core::{Vault, index::SegmentRef};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub struct ClaimRequest {
    pub claim: SegmentRef,
}
#[derive(Deserialize)]
pub struct NoticeMode {
    pub auto_accept: bool,
}

async fn access(
    state: AppState,
    operation: impl FnOnce(&Vault) -> cipherfs::core::Result<Value> + Send + 'static,
) -> Result<Json<Value>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let slot = state.vault.blocking_lock();
        let vault = slot
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?;
        operation(vault).map(Json).map_err(|error| match error {
            cipherfs::core::Error::PermissionDenied(_) => {
                AppError::Forbidden("Recovery claim action is not permitted".into())
            }
            error => AppError::from(error),
        })
    })
    .await
    .map_err(|_| AppError::Internal("Recovery worker failed".into()))?
}

pub async fn claims(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    access(state, |vault| Ok(json!(vault.recovery_claims()?))).await
}
pub async fn claim(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    access(state, |vault| Ok(json!(vault.recovery_claim()?))).await
}
pub async fn accept(
    State(state): State<AppState>,
    Json(request): Json<ClaimRequest>,
) -> Result<Json<Value>, AppError> {
    access(state, move |vault| {
        vault.accept_recovery_claim(&request.claim)?;
        Ok(json!({"accepted": true}))
    })
    .await
}
pub async fn object(
    State(state): State<AppState>,
    Json(request): Json<ClaimRequest>,
) -> Result<Json<Value>, AppError> {
    access(state, move |vault| {
        vault.object_recovery_claim(&request.claim)?;
        Ok(json!({"objected": true}))
    })
    .await
}
pub async fn activate(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    access(state, |vault| {
        Ok(json!({"activated": vault.activate_recovery_claim()?}))
    })
    .await
}
pub async fn notice_mode(
    State(state): State<AppState>,
    Json(request): Json<NoticeMode>,
) -> Result<Json<Value>, AppError> {
    access(state, move |vault| {
        vault.set_recovery_auto_accept(request.auto_accept)?;
        Ok(json!({"auto_accept": request.auto_accept}))
    })
    .await
}

/// Public operational status contains no claim identities or vault paths.
pub async fn health(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    crate::serve::credentials::spawn_session_worker(move || {
        let admitted = state.auth_session.blocking_lock().is_some();
        let slot = state.vault.blocking_lock();
        let Some(vault) = slot
            .as_ref()
            .filter(|vault| {
                // A busy Core mutex is unknown, not sealed. Waiting belongs
                // on this blocking worker, as do the recovery queries below.
                admitted && vault.try_is_unlocked().unwrap_or_else(|| vault.info().unlocked)
            })
        else {
            return Ok(Json(
                json!({"status": "sealed", "sealed": true, "recovery_pending_count": 0, "staged_bytes": slot.as_ref().map_or(Ok(0), cipherfs::core::Vault::staged_bytes)?, "audit_ready": false, "audit_pending": slot.as_ref().and_then(|v| v.audit_operational_status().audit_pending)}),
            ));
        };
        let pending = vault
            .recovery_claims()?
            .into_iter()
            .filter(|claim| {
                claim.can_object
                    && !claim.objected
                    && !claim.revoked
                    && claim.decision == cipherfs::core::RecoveryDecision::Pending
            })
            .count();
        let audit_ready = vault.audit_frontdoors_ready();
        let audit_pending = vault.audit_operational_status().audit_pending;
        Ok(Json(json!({"status": if audit_ready {"ok"} else {"audit_unavailable"}, "sealed": false, "recovery_pending_count": pending, "staged_bytes": vault.staged_bytes()?, "audit_ready": audit_ready, "audit_pending": audit_pending})))
    })
    .await
    .map_err(|_| AppError::Internal("Health worker failed".into()))?
}

/// A live listener is ready for data access only while its vault is unlocked.
pub async fn ready(
    state: State<AppState>,
) -> Result<(axum::http::StatusCode, Json<Value>), AppError> {
    let value = health(state).await?;
    let status = if value.0["sealed"] == false && value.0["audit_ready"] == true {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    };
    Ok((status, value))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use cipherfs::core::{Clock, SystemClock};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    use std::time::Duration;

    type UnlockProbe = Box<dyn Fn() -> Option<bool> + Send + Sync>;
    struct BusyClock {
        probe: Mutex<Option<UnlockProbe>>,
        armed: AtomicBool,
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl Clock for BusyClock {
        fn now_ms(&self) -> u64 {
            let busy = self
                .probe
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|probe| probe().is_none());
            if busy && self.armed.swap(false, Ordering::AcqRel) {
                self.entered.send(()).unwrap();
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
            }
            SystemClock.now_ms()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn busy_core_does_not_report_an_admitted_unlocked_owner_as_sealed() {
        let root = tempfile::tempdir().unwrap();
        let (entered, arrival) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let clock = Arc::new(BusyClock {
            probe: Default::default(),
            armed: AtomicBool::new(false),
            entered,
            release: Mutex::new(resume),
        });
        let vault = Vault::create_with_clock(root.path(), "password", clock.clone()).unwrap();
        let state = AppState::new(root.path().to_path_buf());
        *state.vault.lock().await = Some(vault.clone());
        *state.auth_session.lock().await = Some("synthetic-health-session".into());
        let observer = vault.clone();
        *clock.probe.lock().unwrap() = Some(Box::new(move || observer.try_is_unlocked()));
        clock.armed.store(true, Ordering::Release);
        let writing = vault.clone();
        let writer = tokio::task::spawn_blocking(move || writing.write_file("busy", b"fixture"));
        arrival.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(vault.try_is_unlocked(), None);
        let worker = state.clone();
        let mut checking = tokio::spawn(health(State(worker)));
        let early = tokio::time::timeout(Duration::from_millis(200), &mut checking).await;
        release.send(()).unwrap();
        writer.await.unwrap().unwrap();
        let value = match early {
            Ok(result) => result.unwrap().unwrap(),
            Err(_) => checking.await.unwrap().unwrap(),
        };
        clock.probe.lock().unwrap().take();
        vault.close().unwrap();
        let sealed = health(State(state.clone())).await.unwrap();
        state.vault.lock().await.take();
        assert_eq!(
            value.0["sealed"], false,
            "Lock contention is unknown, not a sealed owner"
        );
        assert_eq!(
            sealed.0["sealed"], true,
            "A truly closed Core must still report sealed"
        );
    }
}
