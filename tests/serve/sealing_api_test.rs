//! Sealed ownership, authenticated generation changes and fresh-source retries.
#![allow(clippy::unwrap_used)]
use axum::{
    Json,
    body::Body,
    extract::State,
    http::{Request, StatusCode},
};
use cipherfs::core::Vault;
use cipherfs::serve::{
    auth,
    daemon::{Daemon, ListenerConfig, ServeConfig, VaultConfig},
    local_api::LocalClient,
};
use tower::ServiceExt;

fn config(path: &std::path::Path) -> ServeConfig {
    ServeConfig {
        #[cfg(feature = "s3-gateway")]
        s3_gateway: None,
        vaults: vec![VaultConfig {
            name: "fixture".into(),
            vault_path: path.to_path_buf(),
            full_storage: None,
            unlock_source_ref: None,
            #[cfg(feature = "sync")]
            auto_unseal: None,
            #[cfg(feature = "sync")]
            credential_bindings: Vec::new(),
        }],
        listeners: vec![ListenerConfig {
            listen_address: "127.0.0.1:0".parse().unwrap(),
            tls: None,
        }],
        #[cfg(feature = "sync")]
        secret_sources: Default::default(),
    }
}

async fn post(
    router: &axum::Router,
    path: &str,
    value: serde_json::Value,
    token: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::post(path).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::from(value.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sealed_owner_keeps_private_discovery_and_never_revives_old_sessions_or_handles() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    vault
        .write_file("file", b"seal integration fixture")
        .unwrap();
    vault.close().unwrap();
    let daemon = Daemon::start(config(root.path()), Default::default())
        .await
        .unwrap();
    let state = daemon.states().next().unwrap().clone();
    let router = daemon.router();
    let local = LocalClient::discover(root.path()).unwrap().unwrap();
    let owner = state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .owner_info()
        .unwrap();
    assert!(state.vault.lock().await.as_ref().unwrap().is_sealed());
    assert!(Vault::open(root.path(), "password").is_err());
    let (status, response) = post(
        &router,
        "/api/v1/unseal",
        serde_json::json!({"kind":"configured"}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(response.get("token_secret").is_none());
    assert!(local.json("GET", "/files", None).await.is_err());
    let (status, _) = post(
        &router,
        "/api/v1/unseal",
        serde_json::json!({"kind":"password","password_secret":"wrong"}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(state.vault.lock().await.as_ref().unwrap().is_sealed());
    let login = auth::login(
        State(state.clone()),
        Json(auth::LoginRequest {
            password: agent_first_data::secret::SecretString::new("password"),
        }),
    )
    .await
    .unwrap();
    let handle = state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .open_file_handle("file")
        .unwrap();
    let (status, _) = post(
        &router,
        "/api/v1/unseal",
        serde_json::json!({"kind":"password","password_secret":"wrong"}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .read_file("file")
            .unwrap(),
        b"seal integration fixture"
    );
    let (status, response) = post(
        &router,
        "/api/v1/seal",
        serde_json::json!({}),
        Some(login.token.expose_secret()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["sealed"], true);
    assert!(state.vault.lock().await.as_ref().unwrap().is_sealed());
    assert!(handle.info().is_err());
    let (status, _) = post(
        &router,
        "/api/v1/seal",
        serde_json::json!({}),
        Some(login.token.expose_secret()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let local = LocalClient::discover(root.path()).unwrap().unwrap();
    local
        .json(
            "POST",
            "/unseal",
            Some(serde_json::json!({"kind":"password","password_secret":"password"})),
        )
        .await
        .unwrap();
    assert_eq!(
        state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .owner_info()
            .unwrap(),
        owner
    );
    assert!(handle.info().is_err());
    assert_eq!(
        state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .read_file("file")
            .unwrap(),
        b"seal integration fixture"
    );
    daemon.shutdown().await.unwrap();
    drop(handle);
    assert!(LocalClient::discover(root.path()).unwrap().is_none());
    Vault::open(root.path(), "password")
        .unwrap()
        .close()
        .unwrap();
}

#[cfg(all(unix, feature = "sync"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_service_key_retries_fresh_and_restart_auto_unseals_without_password() {
    use cipherfs::serve::daemon::AutoUnsealConfig;
    use cipherfs::sync::credential_sources::SecretSourceConfig;
    use std::{os::unix::fs::PermissionsExt, time::Duration};
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("vault");
    let source = root.path().join("secrets");
    std::fs::create_dir(&source).unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key = zeroize::Zeroizing::new([0x62; 32]);
    let vault = Vault::create(&path, "password").unwrap();
    vault
        .write_file("file", b"automatic unseal fixture")
        .unwrap();
    vault.add_unlock_key_source("service", &key).unwrap();
    vault.remove_unlock_source("password").unwrap();
    vault.remove_unlock_source("recovery").unwrap();
    let device = vault.device_id().unwrap();
    vault.close().unwrap();
    let make_config = || {
        let mut config = config(&path);
        config.secret_sources.insert(
            "service".into(),
            SecretSourceConfig::Files {
                directory_path: source.clone(),
            },
        );
        config.vaults[0].auto_unseal = Some(AutoUnsealConfig::Key {
            source_id: "service".into(),
            credential_ref: cipherfs::core::storage::CredentialReference {
                source: "service".into(),
                name: "key".into(),
            },
        });
        config
    };
    let daemon = Daemon::start(make_config(), Default::default())
        .await
        .unwrap();
    let state = daemon.states().next().unwrap().clone();
    let router = daemon.router();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(state.vault.lock().await.as_ref().unwrap().is_sealed());
    assert!(LocalClient::discover(&path).unwrap().is_some());
    let response = router
        .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let write_key = || {
        std::fs::write(source.join("key"), &*key).unwrap();
        std::fs::set_permissions(source.join("key"), std::fs::Permissions::from_mode(0o400))
            .unwrap();
    };
    write_key();
    let wait = |state: cipherfs::serve::AppState| async move {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if state.auth_session.lock().await.is_some()
                    && state.vault.lock().await.as_ref().unwrap().try_is_unlocked() == Some(true)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    };
    wait(state.clone()).await;
    assert_eq!(
        state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .device_id()
            .unwrap(),
        device
    );
    daemon.shutdown().await.unwrap();
    let daemon = Daemon::start(make_config(), Default::default())
        .await
        .unwrap();
    let state = daemon.states().next().unwrap().clone();
    wait(state.clone()).await;
    assert_eq!(
        state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .read_file("file")
            .unwrap(),
        b"automatic unseal fixture"
    );
    let local = LocalClient::discover(&path).unwrap().unwrap();
    local.json("POST", "/seal", None).await.unwrap();
    std::fs::remove_file(source.join("key")).unwrap();
    assert!(
        local
            .json(
                "POST",
                "/unseal",
                Some(serde_json::json!({"kind":"configured"}))
            )
            .await
            .is_err()
    );
    assert!(state.vault.lock().await.as_ref().unwrap().is_sealed());
    write_key();
    local
        .json(
            "POST",
            "/unseal",
            Some(serde_json::json!({"kind":"configured"})),
        )
        .await
        .unwrap();
    daemon.shutdown().await.unwrap();
}
