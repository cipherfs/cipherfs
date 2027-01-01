//! Real owner session rotation and real QUIC/SAS controller option selection.
#![cfg(all(feature = "sync", feature = "iroh-p2p"))]
use crate::serve::{
    AppState,
    api::{devices, types},
    auth,
};
use axum::{Json, extract::State};
use cipherfs::core::{LocalArtifactOptions, Vault};
use cipherfs::sync::{
    RelayConfig,
    pairing::{PairTicket, PairingListener},
};
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "synthetic-web-options-password";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_rotation_and_recovery_reset_keep_local_budget_and_same_owner_lease() -> TestResult
{
    let root = tempfile::tempdir()?;
    let path = root.path().join("owner");
    let (vault, recovery) = Vault::create_with_recovery_key(&path, PASSWORD)?;
    vault.close()?;
    let options = LocalArtifactOptions::new(Some(64 * 1024 * 1024), Some(12345))?;
    let state = AppState::new_with_options(path.clone(), options);
    let result: TestResult = async {
        drop(
            auth::login(
                State(state.clone()),
                Json(auth::LoginRequest {
                    password: agent_first_data::secret::SecretString::new(PASSWORD),
                }),
            )
            .await?,
        );
        let first_id = state
            .auth_session
            .lock()
            .await
            .clone()
            .ok_or("session missing")?;
        let first = state
            .local_api
            .credentials
            .for_session(&first_id)
            .ok_or("context missing")?;
        assert_eq!(first.artifact_options, options);
        let local =
            crate::serve::local_api::LocalClient::discover(&path)?.ok_or("IPC owner missing")?;
        let policy = local
            .json(
                "POST",
                "/local/command",
                Some(serde_json::json!({"op": "artifact_policy"})),
            )
            .await?;
        assert_eq!(
            policy["max_wire_size_bytes"].as_u64(),
            Some(64 * 1024 * 1024)
        );
        assert_eq!(policy["max_entries_count"].as_u64(), Some(12345));
        let lease = cipherfs::core::read_owner(&path)?
            .ok_or("owner missing")?
            .lease_id;
        // Unknown JSON fields are ignored and cannot raise policy.
        let requested: auth::LoginRequest = serde_json::from_value(serde_json::json!({
            "password_secret": PASSWORD, "max_wire_size_bytes": 536870912, "max_entries_count": 1000000
        }))?;
        drop(auth::login(State(state.clone()), Json(requested)).await?);
        assert!(first.context.is_closed());
        let second_id = state
            .auth_session
            .lock()
            .await
            .clone()
            .ok_or("new session missing")?;
        assert_ne!(first_id, second_id);
        let second = state
            .local_api
            .credentials
            .for_session(&second_id)
            .ok_or("fresh context missing")?;
        assert_eq!(second.artifact_options, options);
        assert!(!second.context.is_closed());
        assert_eq!(
            cipherfs::core::read_owner(&path)?
                .ok_or("owner missing")?
                .lease_id,
            lease
        );
        drop(auth::logout(State(state.clone())).await?);
        assert!(second.context.is_closed());
        drop(
            auth::reset_password(
                State(state.clone()),
                None,
                Json(auth::ResetPasswordRequest {
                    recovery_key: recovery.to_text(),
                    new_password: agent_first_data::secret::SecretString::new("synthetic-web-new-password"),
                }),
            )
            .await?,
        );
        let reset_id = state
            .auth_session
            .lock()
            .await
            .clone()
            .ok_or("reset session missing")?;
        let reset = state
            .local_api
            .credentials
            .for_session(&reset_id)
            .ok_or("reset context missing")?;
        assert_eq!(reset.artifact_options, options);
        assert_eq!(state.artifact_options(), options);
        Ok(())
    }
    .await;
    let cleanup = auth::logout(State(state.clone())).await;
    result?;
    drop(cleanup?);
    Vault::open(&path, "synthetic-web-new-password")?.close()?;
    Ok(())
}

struct OwnedTask<T>(Option<tokio::task::JoinHandle<T>>);
impl<T> Drop for OwnedTask<T> {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}
impl<T> OwnedTask<T> {
    async fn join(&mut self) -> TestResult<T> {
        let value = self.0.as_mut().ok_or("fixture task missing")?.await;
        self.0.take();
        Ok(value?)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn actual_pairing_controller_uses_owner_budgets_and_preserves_explicit_sas() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("owner");
    Vault::create(&path, PASSWORD)?.close()?;
    let options = LocalArtifactOptions::new(Some(64 * 1024 * 1024), Some(12345))?;
    let limits = options.logical_limits();
    let state = AppState::new_with_options(path.clone(), options);
    let result: TestResult = async {
        drop(
            auth::login(
                State(state.clone()),
                Json(auth::LoginRequest {
                    password: agent_first_data::secret::SecretString::new(PASSWORD),
                }),
            )
            .await?,
        );
        let listener = PairingListener::new("new-device", RelayConfig::no_relay(), limits).await?;
        let ticket = listener.ticket_text()?;
        PairTicket::parse(ticket.expose_secret())?;
        let mut incoming = OwnedTask(Some(tokio::spawn(listener.incoming())));
        let started = devices::pairing_start(
            State(state.clone()),
            Json(types::PairingStartRequest {
                ticket_secret: ticket.clone(),
                direct: true,
            }),
        )
        .await?
        .0;
        let receiver =
            tokio::time::timeout(std::time::Duration::from_secs(10), incoming.join()).await???;
        assert_eq!(receiver.sas(), started.sas.expose_secret());
        let completed_path = root.path().join("new-device");
        let mut completed = OwnedTask(Some(tokio::spawn(async move {
            receiver.complete(completed_path, PASSWORD).await
        })));
        let confirmed = devices::pairing_confirm(
            State(state.clone()),
            Json(types::PairingConfirmRequest {
                pairing_id: started.pairing_id,
                confirmed_sas: started.sas,
            }),
        )
        .await?
        .0;
        let paired =
            tokio::time::timeout(std::time::Duration::from_secs(10), completed.join()).await???;
        assert_eq!(paired.device_id()?.to_string(), confirmed.device);
        paired.close()?;
        Ok(())
    }
    .await;
    let cleanup = auth::logout(State(state.clone())).await;
    result?;
    drop(cleanup?);
    Vault::open(&path, PASSWORD)?.close()?;
    Ok(())
}
