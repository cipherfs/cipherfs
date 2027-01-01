//! Daemon isolation and the private-transport mount boundary.
#![allow(clippy::unwrap_used)]

use axum::{
    Json,
    body::Body,
    extract::State,
    http::{Request, StatusCode},
};
use cipherfs::core::Vault;
use cipherfs::serve::{
    AppError, auth,
    daemon::{Daemon, ListenerConfig, ServeConfig, VaultConfig},
    local_api::LocalClient,
    owner_mount::{MountRequest, OwnerMountService},
};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tower::ServiceExt;

#[derive(Default)]
struct Mounts {
    requested: AtomicUsize,
    stopped: AtomicUsize,
}
impl OwnerMountService for Mounts {
    fn request(&self, vault: Vault, _: PathBuf, _: MountRequest) -> Result<(), AppError> {
        assert_eq!(vault.try_is_unlocked(), Some(true));
        self.requested.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn shutdown(&self) -> Result<(), AppError> {
        self.stopped.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aliases_isolate_sessions_and_only_private_transport_can_request_mounts() {
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("first");
    let second = root.path().join("second");
    for path in [&first, &second] {
        Vault::create(path, "password").unwrap().close().unwrap();
    }
    let mounts = Arc::new(Mounts::default());
    let other = Arc::new(Mounts::default());
    let config = ServeConfig {
        #[cfg(feature = "s3-gateway")]
        s3_gateway: None,
        vaults: vec![
            VaultConfig {
                name: "first".into(),
                vault_path: first.clone(),
                full_storage: None,
                unlock_source_ref: None,
                #[cfg(feature = "sync")]
                auto_unseal: None,
                #[cfg(feature = "sync")]
                credential_bindings: Vec::new(),
            },
            VaultConfig {
                name: "second".into(),
                vault_path: second.clone(),
                full_storage: None,
                unlock_source_ref: None,
                #[cfg(feature = "sync")]
                auto_unseal: None,
                #[cfg(feature = "sync")]
                credential_bindings: Vec::new(),
            },
        ],
        listeners: vec![ListenerConfig {
            listen_address: "127.0.0.1:0".parse().unwrap(),
            tls: None,
        }],
        #[cfg(feature = "sync")]
        secret_sources: Default::default(),
    };
    let daemon = Daemon::start_with_mounts(
        config,
        Default::default(),
        vec![mounts.clone(), other.clone()],
    )
    .await
    .unwrap();
    let states: Vec<_> = daemon.states().cloned().collect();
    let router = daemon.router();
    let response = router
        .clone()
        .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let login = auth::login(
        State(states[0].clone()),
        Json(auth::LoginRequest {
            password: agent_first_data::secret::SecretString::new("password"),
        }),
    )
    .await
    .unwrap();
    let _ = auth::login(
        State(states[1].clone()),
        Json(auth::LoginRequest {
            password: agent_first_data::secret::SecretString::new("password"),
        }),
    )
    .await
    .unwrap();
    let response = router
        .clone()
        .oneshot(
            Request::get("/vaults/second/api/v1/files")
                .header(
                    "authorization",
                    format!("Bearer {}", login.token.expose_secret()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let request = serde_json::json!({"mount_point_path":root.path().join("target")});
    let response = router
        .clone()
        .oneshot(
            Request::post("/vaults/first/api/v1/local/mount")
                .header(
                    "authorization",
                    format!("Bearer {}", login.token.expose_secret()),
                )
                .header("content-type", "application/json")
                .body(Body::from(request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(mounts.requested.load(Ordering::SeqCst), 0);
    let local = LocalClient::discover(&first).unwrap().unwrap();
    local
        .json("POST", "/local/mount", Some(request))
        .await
        .unwrap();
    assert_eq!(mounts.requested.load(Ordering::SeqCst), 1);
    let response = router
        .clone()
        .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    local.json("POST", "/vault/lock", None).await.unwrap();
    assert_eq!(mounts.stopped.load(Ordering::SeqCst), 1);
    assert_eq!(other.stopped.load(Ordering::SeqCst), 0);
    let response = router
        .oneshot(
            Request::get("/vaults/second/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    Vault::open(&first, "password").unwrap().close().unwrap();
    daemon.shutdown().await.unwrap();
    assert!(
        cipherfs::serve::login_owner(
            &states[1],
            agent_first_data::secret::SecretString::new("password")
        )
        .await
        .is_err()
    );
    Vault::open(&second, "password").unwrap().close().unwrap();
}

#[test]
fn invalid_config_never_echoes_unknown_fields_or_private_values() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("config.json");
    std::fs::write(
        &path,
        r#"{"vaults":[],"password-secret-canary":"file-key-canary"}"#,
    )
    .unwrap();
    let error = ServeConfig::read(&path).err().unwrap().to_string();
    assert_eq!(error, "Invalid serve configuration");
    assert!(!error.contains("canary"));
    for address in ["0.0.0.0:3000", "[::]:3000", "192.0.2.1:3000"] {
        let config = serde_json::json!({"vaults":[{"name":"test","vault_path":root.path()}],
            "listeners":[{"listen_address":address}]});
        std::fs::write(&path, config.to_string()).unwrap();
        assert!(
            ServeConfig::read(&path)
                .err()
                .unwrap()
                .to_string()
                .contains("require TLS")
        );
    }
}

#[cfg(all(unix, feature = "s3"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_file_references_reach_the_private_owner_and_never_persist_secrets() {
    use std::os::unix::fs::PermissionsExt;
    for name in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        assert!(
            std::env::var_os(name).is_none(),
            "AWS credential environment must be absent"
        );
    }
    let ready = std::env::var_os("CIPHERFS_S3_FIXTURE_READY_PATH").unwrap();
    let ready: serde_json::Value = serde_json::from_slice(&std::fs::read(ready).unwrap()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let vault_path = root.path().join("vault");
    Vault::create(&vault_path, "password")
        .unwrap()
        .close()
        .unwrap();
    let credentials_path = root.path().join("credentials");
    std::fs::create_dir(&credentials_path).unwrap();
    let source_path = credentials_path.join("s3");
    let secrets = [
        "CIPHERFSTESTACCESS0001",
        "cipherfs-fixture-only-secret-0001",
        "cipherfs-fixture-only-session-0001",
    ];
    std::fs::write(&source_path, serde_json::to_vec(&serde_json::json!({"access_key_secret":secrets[0],"secret_key_secret":secrets[1],"session_token_secret":secrets[2]})).unwrap()).unwrap();
    std::fs::set_permissions(&source_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    let location = serde_json::json!({"kind":"s3","bucket":"test-bucket","region":"us-east-1","endpoint_url":ready["endpoint_url"],"prefix":format!("vault/writer-no-delete/owner-{}", cipherfs::core::StoreId::random())});
    let config = serde_json::json!({
        "secret_sources":{"files":{"kind":"files","directory_path":credentials_path}},
        "vaults":[{"name":"source-test","vault_path":vault_path,"credential_bindings":[{"location":location,"credential_ref":{"source":"files","name":"s3"}}]}],
        "listeners":[{"listen_address":"127.0.0.1:0"}]
    });
    let daemon = Daemon::start(serde_json::from_value(config).unwrap(), Default::default())
        .await
        .unwrap();
    let state = daemon.states().next().unwrap().clone();
    let _ = auth::login(
        State(state),
        Json(auth::LoginRequest {
            password: agent_first_data::secret::SecretString::new("password"),
        }),
    )
    .await
    .unwrap();
    let client = LocalClient::discover(&vault_path).unwrap().unwrap();
    let added: serde_json::Value = client
        .json(
            "POST",
            "/local/command",
            Some(serde_json::json!({"op":"store_add","location":location})),
        )
        .await
        .unwrap();
    let report: serde_json::Value = client
        .json(
            "POST",
            "/local/command",
            Some(serde_json::json!({"op":"store_check_permissions","id":added["id"]})),
        )
        .await
        .unwrap();
    assert_eq!(report["report"]["delete_denied"], true);
    std::fs::remove_file(source_path).unwrap();
    let missing = client
        .json(
            "POST",
            "/local/command",
            Some(serde_json::json!({"op":"store_check_permissions","id":added["id"]})),
        )
        .await;
    assert!(
        missing.is_err(),
        "A missing configured source must not fall back to environment credentials"
    );
    daemon.shutdown().await.unwrap();
    let mut pending = vec![vault_path];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else if entry.file_type().unwrap().is_file() {
                let bytes = std::fs::read(entry.path()).unwrap();
                for secret in secrets {
                    assert!(
                        !bytes
                            .windows(secret.len())
                            .any(|window| window == secret.as_bytes()),
                        "Provider secret entered the vault directory"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn service_has_no_static_ui_or_catalog_routes() {
    let root = tempfile::tempdir().unwrap();
    let router = cipherfs::serve::create_router(cipherfs::serve::AppState::new(root.path().into()));
    for path in ["/", "/assets/app.js", "/api/v1/vaults", "/vaults/personal"] {
        let response = router
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let response = router
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let status: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(status["staged_bytes"].as_u64(), Some(0));
}
